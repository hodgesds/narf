// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright © 1999-2010 David Woodhouse <dwmw2@infradead.org>
// Copyright © 2006 Red Hat UK Limited
// Linux sources for portions of this file:
// - drivers/mtd/mtdcore.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdcore.c
//   Original authors: David Woodhouse, Red Hat UK Limited
// - include/linux/mtd/mtd.h, include/uapi/mtd/mtd-abi.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/linux/mtd/mtd.h
// Modified for NARF (Rust rewrite of the MTD core model). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! MTD core — the memory-technology-device layer for raw flash.
//!
//! Raw flash is not a block device: it erases in large blocks to
//! all-ones, NOR programs with AND semantics (a program only clears
//! bits), NAND programs whole pages and carries out-of-band (OOB)
//! bytes per page, blocks go bad, and reads can come back with
//! corrected bitflips. Linux models all of that in `struct mtd_info`
//! (`include/linux/mtd/mtd.h`) and the checks in `mtdcore.c`; this
//! crate is that model:
//!
//! - [`MtdOps`] is what a flash driver implements — the
//!   `mtd_info->_read/_write/_erase/_read_oob/...` hooks, always
//!   addressed in the **master** device's offsets.
//! - [`MtdInfo`] is the registered device record (`struct mtd_info`):
//!   geometry, flags, ECC limits and statistics, plus the master ops
//!   and this device's offset inside the master. Its methods are the
//!   `mtd_read()` / `mtd_write()` / `mtd_erase()` / ... wrappers: they
//!   bounds-check, honour `MTD_WRITEABLE`, translate partition offsets
//!   and fold ECC results into `-EUCLEAN` / `-EBADMSG` exactly as
//!   `mtdcore.c` does, so drivers and users never re-derive them.
//! - [`registry`] numbers devices the way `idr_alloc(&mtd_idr, …)`
//!   does (lowest free index) and runs the `register_mtd_user()`
//!   notifiers, so `/dev/mtdN`, `mtdblockN` and `/proc/mtd` can
//!   follow devices as they come and go.
//! - [`partitions`] is `mtdpart.c` (`allocate_partition` sanity rules,
//!   partitions as first-class devices) and the
//!   `mtd_device_parse_register()` flow over the [`cmdlinepart`]
//!   (`mtdparts=`) and [`ofpart`] (DT `fixed-partitions`) parsers.
//! - [`mtdram`] is `drivers/mtd/devices/mtdram.c`, the RAM-backed test
//!   device.
//!
//! The character device, block translation layer and flash drivers
//! sit above or beside this crate and only use the API here.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

pub mod cfi;
pub mod chardev;
pub mod class;
pub mod cmdlinepart;
pub mod concat;
pub mod mtdblock;
pub mod mtdram;
pub mod nand_hamming;
pub mod nvmem;
pub mod ofpart;
pub mod partitions;
pub mod physmap;
pub mod procfs;
pub mod rawnand;
pub mod registry;
pub mod sfdp;
pub mod spi_drivers;
pub mod spi_mem;
pub mod spi_nor;
pub mod spinand;
pub mod ubi;

#[cfg(feature = "kernel-test")]
mod tests;
#[cfg(feature = "kernel-test")]
mod tests_cfi;
#[cfg(feature = "kernel-test")]
mod tests_rawnand;
#[cfg(feature = "kernel-test")]
mod tests_spi_drivers;
#[cfg(feature = "kernel-test")]
mod tests_spi_nor;
#[cfg(feature = "kernel-test")]
mod tests_spinand;
#[cfg(feature = "kernel-test")]
mod tests_ubi;

// ── UAPI constants (include/uapi/mtd/mtd-abi.h) ─────────────────────

/// `MTD_ABSENT` .. `MTD_MLCNANDFLASH`: the `type` byte of
/// `struct mtd_info_user` and `/sys/class/mtd/mtdN/type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MtdType {
    /// `MTD_ABSENT`.
    Absent = 0,
    /// `MTD_RAM`.
    Ram = 1,
    /// `MTD_ROM`.
    Rom = 2,
    /// `MTD_NORFLASH`.
    NorFlash = 3,
    /// `MTD_NANDFLASH` (SLC NAND).
    NandFlash = 4,
    /// `MTD_DATAFLASH`.
    DataFlash = 6,
    /// `MTD_UBIVOLUME`.
    UbiVolume = 7,
    /// `MTD_MLCNANDFLASH` (MLC/TLC NAND).
    MlcNandFlash = 8,
}

impl MtdType {
    /// The sysfs `type` attribute string (`mtd_type_show`).
    pub fn sysfs_name(self) -> &'static str {
        match self {
            MtdType::Absent => "absent",
            MtdType::Ram => "ram",
            MtdType::Rom => "rom",
            MtdType::NorFlash => "nor",
            MtdType::NandFlash => "nand",
            MtdType::DataFlash => "dataflash",
            MtdType::UbiVolume => "ubi",
            MtdType::MlcNandFlash => "mlc-nand",
        }
    }

    /// `mtd_type_is_nand()`: NAND-class devices (page writes, OOB,
    /// bad blocks).
    pub fn is_nand(self) -> bool {
        matches!(self, MtdType::NandFlash | MtdType::MlcNandFlash)
    }
}

/// Device is writeable (`MTD_WRITEABLE`).
pub const MTD_WRITEABLE: u32 = 0x400;
/// Single bits can be flipped (`MTD_BIT_WRITEABLE`).
pub const MTD_BIT_WRITEABLE: u32 = 0x800;
/// No erase necessary (`MTD_NO_ERASE`).
pub const MTD_NO_ERASE: u32 = 0x1000;
/// Always locked after reset (`MTD_POWERUP_LOCK`).
pub const MTD_POWERUP_LOCK: u32 = 0x2000;
/// Emulate SLC behaviour on MLC NAND (`MTD_SLC_ON_MLC_EMULATION`).
pub const MTD_SLC_ON_MLC_EMULATION: u32 = 0x4000;

/// `MTD_CAP_ROM`.
pub const MTD_CAP_ROM: u32 = 0;
/// `MTD_CAP_RAM`.
pub const MTD_CAP_RAM: u32 = MTD_WRITEABLE | MTD_BIT_WRITEABLE | MTD_NO_ERASE;
/// `MTD_CAP_NORFLASH`.
pub const MTD_CAP_NORFLASH: u32 = MTD_WRITEABLE | MTD_BIT_WRITEABLE;
/// `MTD_CAP_NANDFLASH`.
pub const MTD_CAP_NANDFLASH: u32 = MTD_WRITEABLE;

// ── Errors ──────────────────────────────────────────────────────────

/// Errors of the MTD layer, each the errno `mtdcore.c` returns for
/// the same condition ([`MtdError::errno`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MtdError {
    /// Offset or length outside the device, or a malformed request
    /// (`-EINVAL`).
    Invalid,
    /// Write, erase or bad-block marking on a device without
    /// `MTD_WRITEABLE` (`-EROFS`).
    ReadOnly,
    /// The device has no hook for the operation (`-EOPNOTSUPP`).
    NotSupported,
    /// Uncorrectable ECC error; the data was still read as far as
    /// the device could (`-EBADMSG`).
    EccFailed,
    /// Program or erase did not complete or verify (`-EIO`).
    Io,
    /// Erase failed at a known address (`-EIO`, with
    /// `erase_info.fail_addr` set). The address is relative to the
    /// device the erase was issued on.
    EraseFailed {
        /// First byte of the erase block that failed.
        fail_addr: u64,
    },
    /// The device or index does not exist (`-ENODEV`).
    NoDevice,
    /// The registry is out of indices (`-ENOSPC`).
    NoSpace,
    /// The device is busy (`-EBUSY`), e.g. removing an open device.
    Busy,
    /// The device has no data of the kind asked for (`-ENODATA`), e.g.
    /// OTP on a CFI part without protection registers.
    NoData,
    /// The request crosses a boundary it must not (`-EXDEV`), e.g.
    /// locking part of a CFI protection register group.
    CrossDevice,
    /// An NVMEM access past the end of the device (`-ERANGE`,
    /// `nvmem_access_locked()`).
    OutOfRange,
}

impl MtdError {
    /// The positive errno value for this error.
    pub fn errno(self) -> i32 {
        match self {
            MtdError::Invalid => 22,      // EINVAL
            MtdError::ReadOnly => 30,     // EROFS
            MtdError::NotSupported => 95, // EOPNOTSUPP
            MtdError::EccFailed => 74,    // EBADMSG
            MtdError::Io => 5,            // EIO
            MtdError::EraseFailed { .. } => 5,
            MtdError::NoDevice => 19,    // ENODEV
            MtdError::NoSpace => 28,     // ENOSPC
            MtdError::Busy => 16,        // EBUSY
            MtdError::NoData => 61,      // ENODATA
            MtdError::CrossDevice => 18, // EXDEV
            MtdError::OutOfRange => 34,  // ERANGE
        }
    }
}

/// `EUCLEAN`: a read corrected bitflips at or above the device's
/// bitflip threshold — the data is good, but the block should be
/// scrubbed. Returned as a status by [`MtdInfo::read`], not as an
/// error, because the data in the buffer is valid.
pub const EUCLEAN: i32 = 117;

// ── Geometry pieces ─────────────────────────────────────────────────

/// One erase region of a device with mixed erase-block sizes
/// (`struct mtd_erase_region_info`), e.g. a boot-block NOR part.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EraseRegion {
    /// Byte offset of the region from the start of the device.
    pub offset: u64,
    /// Erase-block size inside the region.
    pub erasesize: u32,
    /// Number of erase blocks in the region.
    pub numblocks: u32,
}

impl EraseRegion {
    /// One past the last byte of the region.
    pub fn end(&self) -> u64 {
        self.offset + self.erasesize as u64 * self.numblocks as u64
    }
}

/// ECC statistics (`struct mtd_ecc_stats`, the `ECCGETSTATS` ioctl
/// and the sysfs `corrected_bits` / `ecc_failures` / `bad_blocks` /
/// `bbt_blocks` attributes).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EccStats {
    /// Bitflips the ECC corrected.
    pub corrected: u32,
    /// Uncorrectable ECC errors seen.
    pub failed: u32,
    /// Bad blocks on the device.
    pub badblocks: u32,
    /// Blocks reserved for the bad block table.
    pub bbtblocks: u32,
}

/// What a driver read reports (the non-negative `_read()` return
/// plus what a driver adds to `ecc_stats` on the way).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EccReport {
    /// Largest number of bitflips corrected in any one ECC step.
    pub max_bitflips: u32,
    /// Bitflips corrected in total during this read.
    pub corrected: u32,
    /// ECC steps that could not be corrected during this read. Any
    /// non-zero count makes the read return [`MtdError::EccFailed`]
    /// after the data has been transferred, like `-EBADMSG`.
    pub failed: u32,
}

/// Outcome of a successful [`MtdInfo::read`] (`mtd_read()` returning
/// `0` or `-EUCLEAN`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadStatus {
    /// Largest per-step bitflip count the ECC corrected.
    pub max_bitflips: u32,
    /// `true` when `max_bitflips` reached the device's bitflip
    /// threshold — `mtd_read()` would have returned `-EUCLEAN`.
    pub needs_scrub: bool,
}

/// `MTD_OPS_PLACE_OOB` / `MTD_OPS_AUTO_OOB` / `MTD_OPS_RAW`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OobMode {
    /// OOB data are placed at the given offset (default).
    Place = 0,
    /// OOB data are automatically placed at the free areas the ECC
    /// layout leaves.
    Auto = 1,
    /// Data and OOB are transferred without ECC.
    Raw = 2,
}

impl OobMode {
    /// Decode the UAPI `mode` byte.
    pub fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(OobMode::Place),
            1 => Some(OobMode::Auto),
            2 => Some(OobMode::Raw),
            _ => None,
        }
    }
}

/// A read with OOB (`struct mtd_oob_ops` for `mtd_read_oob()`).
#[derive(Debug)]
pub struct OobReadOps<'a> {
    /// Placement mode.
    pub mode: OobMode,
    /// Page data to read, if any.
    pub data: Option<&'a mut [u8]>,
    /// OOB bytes to read, if any.
    pub oob: Option<&'a mut [u8]>,
    /// Offset into the OOB area of the first page.
    pub ooboffs: u32,
    /// Bytes of page data transferred (`retlen`).
    pub retlen: usize,
    /// OOB bytes transferred (`oobretlen`).
    pub oobretlen: usize,
}

/// A write with OOB (`struct mtd_oob_ops` for `mtd_write_oob()`).
#[derive(Debug)]
pub struct OobWriteOps<'a> {
    /// Placement mode.
    pub mode: OobMode,
    /// Page data to program, if any.
    pub data: Option<&'a [u8]>,
    /// OOB bytes to program, if any.
    pub oob: Option<&'a [u8]>,
    /// Offset into the OOB area of the first page.
    pub ooboffs: u32,
    /// Bytes of page data transferred (`retlen`).
    pub retlen: usize,
    /// OOB bytes transferred (`oobretlen`).
    pub oobretlen: usize,
}

// ── OTP (protection registers) ──────────────────────────────────────

/// `struct otp_info` (`include/uapi/mtd/mtd-abi.h`): one OTP region
/// as `OTPGETREGIONINFO` reports it, in the OTP area's own offsets.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OtpInfo {
    /// First byte of the region.
    pub start: u32,
    /// Size of the region in bytes.
    pub length: u32,
    /// Non-zero when the region is locked (no more programming).
    pub locked: u32,
}

/// `sizeof(struct otp_info)`.
pub const OTP_INFO_SIZE: usize = 12;

impl OtpInfo {
    /// The 12 bytes `OTPGETREGIONINFO` copies out.
    pub fn to_user(&self) -> [u8; OTP_INFO_SIZE] {
        let mut out = [0u8; OTP_INFO_SIZE];
        out[0..4].copy_from_slice(&self.start.to_ne_bytes());
        out[4..8].copy_from_slice(&self.length.to_ne_bytes());
        out[8..12].copy_from_slice(&self.locked.to_ne_bytes());
        out
    }
}

/// Which `mtd_info` OTP hooks a driver sets ([`MtdOps::otp_ops`]).
/// The core and `mtdchar` test the hooks the way Linux tests the
/// `_xxx_prot_*` pointers.
pub mod otp_op {
    /// `_get_fact_prot_info`.
    pub const FACT_INFO: u32 = 1 << 0;
    /// `_read_fact_prot_reg`.
    pub const FACT_READ: u32 = 1 << 1;
    /// `_get_user_prot_info`.
    pub const USER_INFO: u32 = 1 << 2;
    /// `_read_user_prot_reg`.
    pub const USER_READ: u32 = 1 << 3;
    /// `_write_user_prot_reg`.
    pub const USER_WRITE: u32 = 1 << 4;
    /// `_lock_user_prot_reg`.
    pub const USER_LOCK: u32 = 1 << 5;
    /// `_erase_user_prot_reg`.
    pub const USER_ERASE: u32 = 1 << 6;
}

// ── Driver hooks ────────────────────────────────────────────────────

/// What a flash driver implements: the `mtd_info->_xxx()` hooks of
/// the **master** device. Offsets are always master offsets; the
/// [`MtdInfo`] wrappers validate the request and translate partition
/// offsets before calling here, so a driver sees only in-bounds,
/// permitted requests.
///
/// Implementors serialise their own hardware access, like the other
/// driver registries' traits.
pub trait MtdOps: Send + Sync + core::fmt::Debug {
    /// `_read()`: fill `buf` from master offset `from`. NAND drivers
    /// report corrected and uncorrectable ECC steps; devices without
    /// ECC return [`EccReport::default`].
    fn read(&self, from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError>;

    /// `_write()`: program `buf` at master offset `to`. Devices
    /// without `MTD_BIT_WRITEABLE` need `to` and the length aligned
    /// to the write size; NOR programs with AND semantics.
    fn write(&self, _to: u64, _buf: &[u8]) -> Result<(), MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_erase()`: erase `[addr, addr + len)`, which the caller has
    /// checked lies inside the master. Drivers check erase-block
    /// alignment ([`MtdInfo::check_erase_alignment`] does it for
    /// them) and report a failing block as
    /// [`MtdError::EraseFailed`] with a master offset.
    fn erase(&self, _addr: u64, _len: u64) -> Result<(), MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_read_oob()`: read page data and/or OOB from master offset
    /// `from`.
    fn read_oob(&self, _from: u64, _ops: &mut OobReadOps<'_>) -> Result<EccReport, MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_write_oob()`: program page data and/or OOB at master offset
    /// `to`.
    fn write_oob(&self, _to: u64, _ops: &mut OobWriteOps<'_>) -> Result<(), MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `true` when the device tracks bad blocks (`_block_isbad` is
    /// set). Without it every block reads as good.
    fn has_bad_blocks(&self) -> bool {
        false
    }

    /// `_block_isbad()`: is the erase block at master offset `ofs`
    /// bad?
    fn block_isbad(&self, _ofs: u64) -> Result<bool, MtdError> {
        Ok(false)
    }

    /// `_block_isreserved()`: is the block reserved (bad block
    /// table)?
    fn block_isreserved(&self, _ofs: u64) -> Result<bool, MtdError> {
        Ok(false)
    }

    /// `_block_markbad()`: mark the erase block at `ofs` bad.
    fn block_markbad(&self, _ofs: u64) -> Result<(), MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_lock()`: write-protect `[ofs, ofs + len)`.
    fn lock(&self, _ofs: u64, _len: u64) -> Result<(), MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_unlock()`: drop write protection from `[ofs, ofs + len)`.
    fn unlock(&self, _ofs: u64, _len: u64) -> Result<(), MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_is_locked()`: is all of `[ofs, ofs + len)` locked?
    fn is_locked(&self, _ofs: u64, _len: u64) -> Result<bool, MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_sync()`: wait for outstanding operations.
    fn sync(&self) {}

    /// The OTP hooks this driver sets, as [`otp_op`] bits. Without
    /// a bit the matching method below is never called.
    fn otp_ops(&self) -> u32 {
        0
    }

    /// `_get_fact_prot_info()`: the factory OTP regions. `len` is the
    /// caller's buffer size in bytes; a driver whose regions do not
    /// fit returns [`MtdError::NoSpace`].
    fn get_fact_prot_info(&self, _len: usize) -> Result<Vec<OtpInfo>, MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_read_fact_prot_reg()`: read the factory OTP area at `from`.
    /// Returns the bytes read (`retlen`), short at the end of the area.
    fn read_fact_prot_reg(&self, _from: u64, _buf: &mut [u8]) -> Result<usize, MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_get_user_prot_info()`: the user OTP regions.
    fn get_user_prot_info(&self, _len: usize) -> Result<Vec<OtpInfo>, MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_read_user_prot_reg()`: read the user OTP area at `from`.
    fn read_user_prot_reg(&self, _from: u64, _buf: &mut [u8]) -> Result<usize, MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_write_user_prot_reg()`: program the user OTP area at `to`.
    /// Returns the bytes written, short at the end of the area.
    fn write_user_prot_reg(&self, _to: u64, _buf: &[u8]) -> Result<usize, MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_lock_user_prot_reg()`: lock the user OTP regions covering
    /// `[from, from + len)` for good.
    fn lock_user_prot_reg(&self, _from: u64, _len: u64) -> Result<(), MtdError> {
        Err(MtdError::NotSupported)
    }

    /// `_erase_user_prot_reg()`: erase the user OTP regions covering
    /// `[from, from + len)`, on parts whose OTP area erases until
    /// locked.
    fn erase_user_prot_reg(&self, _from: u64, _len: u64) -> Result<(), MtdError> {
        Err(MtdError::NotSupported)
    }
}

// ── The device record ───────────────────────────────────────────────

/// Geometry and capabilities a driver fills in before registering a
/// master device — the static part of `struct mtd_info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtdGeometry {
    /// Device class.
    pub mtd_type: MtdType,
    /// `MTD_WRITEABLE` and friends.
    pub flags: u32,
    /// Total size in bytes.
    pub size: u64,
    /// Erase-block size (the largest one for multi-region parts).
    pub erasesize: u32,
    /// Minimal writable unit: 1 for NOR, the page size for NAND.
    pub writesize: u32,
    /// Size of the write buffer (`writebufsize`); 0 means
    /// `writesize`.
    pub writebufsize: u32,
    /// OOB bytes per page (0 without OOB).
    pub oobsize: u32,
    /// OOB bytes per page free for users in [`OobMode::Auto`].
    pub oobavail: u32,
    /// Erase regions of mixed-erase-size parts; empty when uniform.
    pub erase_regions: Vec<EraseRegion>,
    /// Bitflips the ECC corrects per step (0 without ECC).
    pub ecc_strength: u32,
    /// Data bytes per ECC step.
    pub ecc_step_size: u32,
    /// Bitflips per step at which a read reports `-EUCLEAN`; 0 means
    /// `ecc_strength` (`add_mtd_device()` default).
    pub bitflip_threshold: u32,
}

impl MtdGeometry {
    /// A uniform-erase NOR device of `size` bytes.
    pub fn nor(size: u64, erasesize: u32) -> Self {
        Self {
            mtd_type: MtdType::NorFlash,
            flags: MTD_CAP_NORFLASH,
            size,
            erasesize,
            writesize: 1,
            writebufsize: 0,
            oobsize: 0,
            oobavail: 0,
            erase_regions: Vec::new(),
            ecc_strength: 0,
            ecc_step_size: 0,
            bitflip_threshold: 0,
        }
    }
}

/// A registered (or registrable) MTD device: `struct mtd_info`.
///
/// A master device carries the driver's [`MtdOps`] at offset 0; a
/// partition shares its master's ops at a non-zero `master_offset`.
/// All I/O goes through the methods here, which apply the
/// `mtdcore.c` checks.
pub struct MtdInfo {
    name: String,
    mtd_type: MtdType,
    flags: u32,
    size: u64,
    erasesize: u32,
    writesize: u32,
    writebufsize: u32,
    oobsize: u32,
    oobavail: u32,
    erase_regions: Vec<EraseRegion>,
    ecc_strength: u32,
    ecc_step_size: u32,
    bitflip_threshold: AtomicU32,
    master: Arc<dyn MtdOps>,
    master_offset: u64,
    master_size: u64,
    parent: Option<Arc<MtdInfo>>,
    index: AtomicI32,
    stats: IrqSafeSpinLock<EccStats>,
    /// `mtd->dev.parent`: the `/sys/devices/` path of the physical
    /// device, set by the flash driver before registration.
    dev_parent: IrqSafeSpinLock<Option<String>>,
}

impl core::fmt::Debug for MtdInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MtdInfo")
            .field("name", &self.name)
            .field("index", &self.index())
            .field("type", &self.mtd_type)
            .field("flags", &self.flags)
            .field("size", &self.size)
            .field("erasesize", &self.erasesize)
            .field("writesize", &self.writesize)
            .field("master_offset", &self.master_offset)
            .finish_non_exhaustive()
    }
}

impl MtdInfo {
    /// A master device over `ops`. Fails with [`MtdError::Invalid`]
    /// on geometry `add_mtd_device()` refuses: a zero write size, an
    /// erase size of 0 without `MTD_NO_ERASE`, SLC emulation on a
    /// master, or erase regions that do not tile the device.
    pub fn new_master(
        name: &str,
        geometry: MtdGeometry,
        ops: Arc<dyn MtdOps>,
    ) -> Result<Arc<MtdInfo>, MtdError> {
        // A device is used in every domain from here on, and so is what it has
        // of its driver.
        narf_memory::debug_assert_shared(&*ops);
        let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
        let g = geometry;
        if g.writesize == 0
            || (g.erasesize == 0 && g.flags & MTD_NO_ERASE == 0)
            || g.flags & MTD_SLC_ON_MLC_EMULATION != 0
            || g.oobavail > g.oobsize
            || g.size == 0
        {
            return Err(MtdError::Invalid);
        }
        if !g.erase_regions.is_empty() {
            let mut at = 0u64;
            for r in &g.erase_regions {
                if r.offset != at || r.erasesize == 0 || r.numblocks == 0 {
                    return Err(MtdError::Invalid);
                }
                at = r.end();
            }
            if at != g.size {
                return Err(MtdError::Invalid);
            }
        }
        let bitflip_threshold = if g.bitflip_threshold == 0 {
            g.ecc_strength
        } else {
            g.bitflip_threshold
        };
        Ok(narf_lib::sync::shared_arc(MtdInfo {
            name: String::from(name),
            mtd_type: g.mtd_type,
            flags: g.flags,
            size: g.size,
            erasesize: g.erasesize,
            writesize: g.writesize,
            writebufsize: if g.writebufsize == 0 {
                g.writesize
            } else {
                g.writebufsize
            },
            oobsize: g.oobsize,
            oobavail: g.oobavail,
            erase_regions: g.erase_regions.clone(),
            ecc_strength: g.ecc_strength,
            ecc_step_size: g.ecc_step_size,
            bitflip_threshold: AtomicU32::new(bitflip_threshold),
            master: ops,
            master_offset: 0,
            master_size: g.size,
            parent: None,
            index: AtomicI32::new(-1),
            stats: IrqSafeSpinLock::new(EccStats::default()),
            dev_parent: IrqSafeSpinLock::new(None),
        }))
    }

    /// Build a child record (partition) of `parent`. Used by
    /// [`partitions`]; the caller has already applied
    /// `allocate_partition()`'s sanity rules.
    pub(crate) fn new_child(
        parent: &Arc<MtdInfo>,
        name: String,
        flags: u32,
        offset_in_parent: u64,
        size: u64,
        erasesize: u32,
    ) -> MtdInfo {
        MtdInfo {
            name,
            mtd_type: parent.mtd_type,
            flags,
            size,
            erasesize,
            writesize: parent.writesize,
            writebufsize: parent.writebufsize,
            oobsize: parent.oobsize,
            oobavail: parent.oobavail,
            erase_regions: Vec::new(),
            ecc_strength: parent.ecc_strength,
            ecc_step_size: parent.ecc_step_size,
            bitflip_threshold: AtomicU32::new(parent.bitflip_threshold()),
            master: parent.master.clone(),
            master_offset: parent.master_offset + offset_in_parent,
            master_size: parent.master_size,
            parent: Some(parent.clone()),
            index: AtomicI32::new(-1),
            stats: IrqSafeSpinLock::new(EccStats::default()),
            dev_parent: IrqSafeSpinLock::new(None),
        }
    }

    // ── Accessors ───────────────────────────────────────────────────

    /// Device name (`mtd->name`; the `mtdparts=` id and the
    /// `/proc/mtd` name).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Registry index (`mtd->index`), or `-1` while unregistered.
    pub fn index(&self) -> i32 {
        self.index.load(Ordering::Acquire)
    }

    pub(crate) fn set_index(&self, index: i32) {
        self.index.store(index, Ordering::Release);
    }

    /// Device class.
    pub fn mtd_type(&self) -> MtdType {
        self.mtd_type
    }

    /// `MTD_WRITEABLE` and friends.
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// `true` when `MTD_WRITEABLE` is set.
    pub fn is_writeable(&self) -> bool {
        self.flags & MTD_WRITEABLE != 0
    }

    /// Size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Erase-block size (the largest region's for a partition
    /// spanning regions; `mtd->erasesize`).
    pub fn erasesize(&self) -> u32 {
        self.erasesize
    }

    /// Minimal writable unit.
    pub fn writesize(&self) -> u32 {
        self.writesize
    }

    /// Write buffer size.
    pub fn writebufsize(&self) -> u32 {
        self.writebufsize
    }

    /// OOB bytes per page.
    pub fn oobsize(&self) -> u32 {
        self.oobsize
    }

    /// User-available OOB bytes per page in [`OobMode::Auto`].
    pub fn oobavail(&self) -> u32 {
        self.oobavail
    }

    /// Erase regions (empty for uniform devices and for partitions,
    /// like Linux, which does not copy regions into partitions).
    pub fn erase_regions(&self) -> &[EraseRegion] {
        &self.erase_regions
    }

    /// ECC strength per step.
    pub fn ecc_strength(&self) -> u32 {
        self.ecc_strength
    }

    /// ECC step size.
    pub fn ecc_step_size(&self) -> u32 {
        self.ecc_step_size
    }

    /// Bitflip threshold for `-EUCLEAN`.
    pub fn bitflip_threshold(&self) -> u32 {
        self.bitflip_threshold.load(Ordering::Relaxed)
    }

    /// Set the bitflip threshold (the sysfs `bitflip_threshold` store).
    pub fn set_bitflip_threshold(&self, threshold: u32) {
        self.bitflip_threshold.store(threshold, Ordering::Relaxed);
    }

    /// Set `mtd->dev.parent`: the physical device's path below
    /// `/sys/devices/` (for example `platform/4000000.flash`). Call
    /// before registration; the sysfs nodes are placed under it.
    pub fn set_dev_parent(&self, path: &str) {
        *self.dev_parent.lock() = Some(String::from(path));
    }

    /// `mtd->dev.parent` as a `/sys/devices/` path, or `None` for a
    /// virtual device. A partition's parent is its parent MTD
    /// device's sysfs node when that is registered, else the
    /// parent's own `dev.parent` (`mtd_add_partition()`'s rule
    /// without `CONFIG_MTD_PARTITIONED_MASTER`).
    pub fn dev_parent(&self) -> Option<String> {
        if let Some(p) = self.dev_parent.lock().clone() {
            return Some(p);
        }
        self.parent.as_ref().and_then(|p| p.dev_parent())
    }

    /// Byte offset of this device inside its master (0 for a
    /// master).
    pub fn master_offset(&self) -> u64 {
        self.master_offset
    }

    /// Size of the master device this one lives on
    /// (`mtd_get_master(mtd)->size`).
    pub fn master_size(&self) -> u64 {
        self.master_size
    }

    /// The parent device for a partition (`mtd->parent`).
    pub fn parent(&self) -> Option<&Arc<MtdInfo>> {
        self.parent.as_ref()
    }

    /// `mtd_is_partition()`.
    pub fn is_partition(&self) -> bool {
        self.parent.is_some()
    }

    /// Byte offset of this device inside its parent (the sysfs
    /// `offset` attribute of a partition; 0 for a master).
    pub fn offset_in_parent(&self) -> u64 {
        match &self.parent {
            Some(p) => self.master_offset - p.master_offset,
            None => 0,
        }
    }

    /// The driver ops (the master's).
    pub fn ops(&self) -> &Arc<dyn MtdOps> {
        &self.master
    }

    /// Snapshot of the ECC statistics.
    pub fn ecc_stats(&self) -> EccStats {
        *self.stats.lock()
    }

    /// The `MTD_WRITEABLE`-less copy of this record's flags; used by
    /// the read-only `/dev/mtdNro` path and tests.
    pub fn flags_without_write(&self) -> u32 {
        self.flags & !MTD_WRITEABLE
    }

    fn account(&self, f: impl Fn(&mut EccStats)) {
        f(&mut self.stats.lock());
        let mut p = self.parent.as_deref();
        while let Some(dev) = p {
            f(&mut dev.stats.lock());
            p = dev.parent.as_deref();
        }
    }

    // ── Geometry helpers ────────────────────────────────────────────

    /// The erase-block size of the master at master offset `ofs`
    /// (`mtd->eraseregions` lookup for multi-region parts).
    pub fn master_erasesize_at(&self, master_ofs: u64) -> u32 {
        // A partition has no regions of its own; walk up to the
        // master record, which owns them.
        let mut m = self;
        while let Some(p) = m.parent.as_deref() {
            m = p;
        }
        m.erase_regions
            .iter()
            .find(|r| master_ofs >= r.offset && master_ofs < r.end())
            .map(|r| r.erasesize)
            .unwrap_or(m.erasesize)
    }

    /// Check that `[ofs, ofs + len)` (device offsets) starts and ends
    /// on erase-block boundaries, honouring erase regions. Drivers
    /// call this from [`MtdOps::erase`] (`cfi_varsize_frob` and the
    /// NAND `check_offs_len` do the same job in Linux).
    pub fn check_erase_alignment(&self, ofs: u64, len: u64) -> Result<(), MtdError> {
        let start = self.master_offset + ofs;
        let end = start + len;
        let es = self.master_erasesize_at(start) as u64;
        if es == 0 || start % es != 0 {
            return Err(MtdError::Invalid);
        }
        if len == 0 {
            return Ok(());
        }
        let es_end = self.master_erasesize_at(end - 1) as u64;
        if es_end == 0 || end % es_end != 0 {
            return Err(MtdError::Invalid);
        }
        Ok(())
    }

    /// `true` when `[ofs, ofs + len)` fits inside this device.
    fn in_bounds(&self, ofs: u64, len: u64) -> bool {
        ofs <= self.size && len <= self.size - ofs
    }

    // ── mtd_read() and friends ──────────────────────────────────────

    /// `mtd_read()`: read `buf.len()` bytes at `from`.
    ///
    /// `Ok` carries the max-bitflip count and whether it reached the
    /// bitflip threshold (Linux's `-EUCLEAN`, which still means the
    /// data is good). An uncorrectable ECC step yields
    /// [`MtdError::EccFailed`] **after** filling `buf` as far as the
    /// device could, like `-EBADMSG`.
    pub fn read(&self, from: u64, buf: &mut [u8]) -> Result<ReadStatus, MtdError> {
        if !self.in_bounds(from, buf.len() as u64) {
            return Err(MtdError::Invalid);
        }
        if buf.is_empty() {
            return Ok(ReadStatus::default());
        }
        let report = self.master.read(self.master_offset + from, buf)?;
        self.finish_read(report)
    }

    fn finish_read(&self, report: EccReport) -> Result<ReadStatus, MtdError> {
        if report.corrected != 0 || report.failed != 0 {
            self.account(|s| {
                s.corrected = s.corrected.saturating_add(report.corrected);
                s.failed = s.failed.saturating_add(report.failed);
            });
        }
        if report.failed != 0 {
            return Err(MtdError::EccFailed);
        }
        if self.ecc_strength == 0 {
            return Ok(ReadStatus::default());
        }
        Ok(ReadStatus {
            max_bitflips: report.max_bitflips,
            needs_scrub: report.max_bitflips >= self.bitflip_threshold(),
        })
    }

    /// `mtd_write()`: program `buf` at `to`. Returns the bytes
    /// written (all of `buf` on success).
    pub fn write(&self, to: u64, buf: &[u8]) -> Result<usize, MtdError> {
        if !self.in_bounds(to, buf.len() as u64) {
            return Err(MtdError::Invalid);
        }
        if !self.is_writeable() {
            return Err(MtdError::ReadOnly);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if self.flags & MTD_BIT_WRITEABLE == 0 && self.writesize > 1 {
            let ws = self.writesize as u64;
            if (self.master_offset + to) % ws != 0 || buf.len() as u64 % ws != 0 {
                return Err(MtdError::Invalid);
            }
        }
        self.master.write(self.master_offset + to, buf)?;
        Ok(buf.len())
    }

    /// `mtd_erase()`: erase `[addr, addr + len)`. On a failing block
    /// the error carries the failing address relative to **this**
    /// device (`instr->fail_addr`).
    pub fn erase(&self, addr: u64, len: u64) -> Result<(), MtdError> {
        if self.erasesize == 0 && self.flags & MTD_NO_ERASE == 0 {
            return Err(MtdError::NotSupported);
        }
        if addr >= self.size || len > self.size - addr {
            return Err(MtdError::Invalid);
        }
        if !self.is_writeable() {
            return Err(MtdError::ReadOnly);
        }
        if len == 0 {
            return Ok(());
        }
        match self.master.erase(self.master_offset + addr, len) {
            Err(MtdError::EraseFailed { fail_addr }) => Err(MtdError::EraseFailed {
                fail_addr: fail_addr.saturating_sub(self.master_offset),
            }),
            other => other,
        }
    }

    /// `mtd_check_oob_ops()`.
    fn check_oob_ops(
        &self,
        offs: u64,
        mode: OobMode,
        datlen: Option<usize>,
        ooblen: Option<usize>,
        ooboffs: u32,
    ) -> Result<(), MtdError> {
        if offs > self.size {
            return Err(MtdError::Invalid);
        }
        if let Some(len) = datlen {
            if len as u64 > self.size - offs {
                return Err(MtdError::Invalid);
            }
        }
        if let Some(ooblen) = ooblen {
            if ooblen == 0 {
                return Ok(());
            }
            let per_page = if mode == OobMode::Auto {
                self.oobavail
            } else {
                self.oobsize
            } as u64;
            if per_page == 0 || ooboffs as u64 >= per_page {
                return Err(MtdError::Invalid);
            }
            let ws = self.writesize as u64;
            let pages = self.size / ws - offs / ws;
            let maxooblen = pages * per_page - ooboffs as u64;
            if ooblen as u64 > maxooblen {
                return Err(MtdError::Invalid);
            }
        }
        Ok(())
    }

    /// `mtd_read_oob()`: read page data and/or OOB at `from`. A
    /// data-only request falls back on the plain read hook when the
    /// driver has no OOB hook (`mtd_read_oob_std()`).
    pub fn read_oob(&self, from: u64, ops: &mut OobReadOps<'_>) -> Result<ReadStatus, MtdError> {
        ops.retlen = 0;
        ops.oobretlen = 0;
        let datlen = ops.data.as_ref().map(|d| d.len());
        let ooblen = ops.oob.as_ref().map(|o| o.len());
        self.check_oob_ops(from, ops.mode, datlen, ooblen, ops.ooboffs)?;
        let report = match self.master.read_oob(self.master_offset + from, ops) {
            Err(MtdError::NotSupported) if ops.oob.is_none() => match ops.data.as_deref_mut() {
                Some(data) => {
                    let report = self.master.read(self.master_offset + from, data)?;
                    ops.retlen = data.len();
                    report
                }
                None => EccReport::default(),
            },
            other => other?,
        };
        self.finish_read(report)
    }

    /// `mtd_write_oob()`: program page data and/or OOB at `to`, with
    /// the same data-only fallback on the plain write hook.
    pub fn write_oob(&self, to: u64, ops: &mut OobWriteOps<'_>) -> Result<(), MtdError> {
        ops.retlen = 0;
        ops.oobretlen = 0;
        if !self.is_writeable() {
            return Err(MtdError::ReadOnly);
        }
        let datlen = ops.data.map(|d| d.len());
        let ooblen = ops.oob.map(|o| o.len());
        self.check_oob_ops(to, ops.mode, datlen, ooblen, ops.ooboffs)?;
        match self.master.write_oob(self.master_offset + to, ops) {
            Err(MtdError::NotSupported) if ops.oob.is_none() => {
                if let Some(data) = ops.data {
                    self.write(to, data)?;
                    ops.retlen = data.len();
                }
                Ok(())
            }
            other => other,
        }
    }

    /// `mtd_block_isbad()`.
    pub fn block_isbad(&self, ofs: u64) -> Result<bool, MtdError> {
        if ofs >= self.size {
            return Err(MtdError::Invalid);
        }
        if !self.master.has_bad_blocks() {
            return Ok(false);
        }
        self.master.block_isbad(self.master_offset + ofs)
    }

    /// `mtd_block_isreserved()`.
    pub fn block_isreserved(&self, ofs: u64) -> Result<bool, MtdError> {
        if ofs >= self.size {
            return Err(MtdError::Invalid);
        }
        if !self.master.has_bad_blocks() {
            return Ok(false);
        }
        self.master.block_isreserved(self.master_offset + ofs)
    }

    /// `mtd_block_markbad()`: mark the block at `ofs` bad and count
    /// it in this device's and its ancestors' `badblocks`.
    pub fn block_markbad(&self, ofs: u64) -> Result<(), MtdError> {
        if ofs >= self.size {
            return Err(MtdError::Invalid);
        }
        if !self.is_writeable() {
            return Err(MtdError::ReadOnly);
        }
        self.master.block_markbad(self.master_offset + ofs)?;
        self.account(|s| s.badblocks = s.badblocks.saturating_add(1));
        Ok(())
    }

    fn check_range(&self, ofs: u64, len: u64) -> Result<(), MtdError> {
        if ofs >= self.size || len > self.size - ofs {
            return Err(MtdError::Invalid);
        }
        Ok(())
    }

    /// `mtd_lock()`.
    pub fn lock(&self, ofs: u64, len: u64) -> Result<(), MtdError> {
        self.check_range(ofs, len)?;
        if len == 0 {
            return Ok(());
        }
        self.master.lock(self.master_offset + ofs, len)
    }

    /// `mtd_unlock()`.
    pub fn unlock(&self, ofs: u64, len: u64) -> Result<(), MtdError> {
        self.check_range(ofs, len)?;
        if len == 0 {
            return Ok(());
        }
        self.master.unlock(self.master_offset + ofs, len)
    }

    /// `mtd_is_locked()`.
    pub fn is_locked(&self, ofs: u64, len: u64) -> Result<bool, MtdError> {
        self.check_range(ofs, len)?;
        if len == 0 {
            return Ok(false);
        }
        self.master.is_locked(self.master_offset + ofs, len)
    }

    /// `mtd_sync()`.
    pub fn sync(&self) {
        self.master.sync();
    }

    // ── OTP: mtd_get_fact_prot_info() and friends ───────────────────
    //
    // The OTP area belongs to the chip, not to a partition: like
    // `mtd_get_master()`, every call goes to the master with the
    // OTP area's own offsets.

    /// The [`otp_op`] hooks of the master.
    pub fn otp_ops(&self) -> u32 {
        self.master.otp_ops()
    }

    fn has_otp(&self, op: u32) -> bool {
        self.master.otp_ops() & op != 0
    }

    /// `mtd_get_fact_prot_info()`: the factory OTP regions that fit
    /// in a `len`-byte buffer of `struct otp_info`.
    pub fn get_fact_prot_info(&self, len: usize) -> Result<Vec<OtpInfo>, MtdError> {
        if !self.has_otp(otp_op::FACT_INFO) {
            return Err(MtdError::NotSupported);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        self.master.get_fact_prot_info(len)
    }

    /// `mtd_read_fact_prot_reg()`: the bytes read.
    pub fn read_fact_prot_reg(&self, from: u64, buf: &mut [u8]) -> Result<usize, MtdError> {
        if !self.has_otp(otp_op::FACT_READ) {
            return Err(MtdError::NotSupported);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        self.master.read_fact_prot_reg(from, buf)
    }

    /// `mtd_get_user_prot_info()`.
    pub fn get_user_prot_info(&self, len: usize) -> Result<Vec<OtpInfo>, MtdError> {
        if !self.has_otp(otp_op::USER_INFO) {
            return Err(MtdError::NotSupported);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        self.master.get_user_prot_info(len)
    }

    /// `mtd_read_user_prot_reg()`: the bytes read.
    pub fn read_user_prot_reg(&self, from: u64, buf: &mut [u8]) -> Result<usize, MtdError> {
        if !self.has_otp(otp_op::USER_READ) {
            return Err(MtdError::NotSupported);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        self.master.read_user_prot_reg(from, buf)
    }

    /// `mtd_write_user_prot_reg()`: the bytes written. Writing
    /// nothing at all (past the end of the area) is
    /// [`MtdError::NoSpace`].
    pub fn write_user_prot_reg(&self, to: u64, buf: &[u8]) -> Result<usize, MtdError> {
        if !self.has_otp(otp_op::USER_WRITE) {
            return Err(MtdError::NotSupported);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        match self.master.write_user_prot_reg(to, buf)? {
            0 => Err(MtdError::NoSpace),
            n => Ok(n),
        }
    }

    /// `mtd_lock_user_prot_reg()`.
    pub fn lock_user_prot_reg(&self, from: u64, len: u64) -> Result<(), MtdError> {
        if !self.has_otp(otp_op::USER_LOCK) {
            return Err(MtdError::NotSupported);
        }
        if len == 0 {
            return Ok(());
        }
        self.master.lock_user_prot_reg(from, len)
    }

    /// `mtd_erase_user_prot_reg()`.
    pub fn erase_user_prot_reg(&self, from: u64, len: u64) -> Result<(), MtdError> {
        if !self.has_otp(otp_op::USER_ERASE) {
            return Err(MtdError::NotSupported);
        }
        if len == 0 {
            return Ok(());
        }
        self.master.erase_user_prot_reg(from, len)
    }

    /// Count bad and reserved blocks into this record's statistics,
    /// as `allocate_partition()` does for a new partition and NAND
    /// cores do for a master after scanning the bad block table.
    pub fn scan_bad_blocks(&self) {
        if !self.master.has_bad_blocks() || self.erasesize == 0 {
            return;
        }
        let (mut bad, mut bbt) = (0u32, 0u32);
        let mut ofs = 0u64;
        while ofs < self.size {
            if self.block_isreserved(ofs).unwrap_or(false) {
                bbt += 1;
            } else if self.block_isbad(ofs).unwrap_or(false) {
                bad += 1;
            }
            ofs += self.erasesize as u64;
        }
        let mut s = self.stats.lock();
        s.badblocks = bad;
        s.bbtblocks = bbt;
    }
}
