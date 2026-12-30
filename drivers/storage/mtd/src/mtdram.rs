// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999 Alexander Larsson <alex@cendio.se>
// Copyright (c) 2005 Joern Engel <joern@wh.fh-wedel.de>
// Linux sources for portions of this file:
// - drivers/mtd/devices/mtdram.c ("This code is GPL")
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/devices/mtdram.c
//   Original authors: Alexander Larsson, Joern Engel
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `mtdram`: an MTD device backed by kernel RAM.
//!
//! The Linux test device: `MTD_RAM` type with `MTD_CAP_RAM` flags
//! (writeable, bit-writeable, no erase needed), write size 1, a plain
//! copy for writes, and an erase that fills whole erase blocks with
//! `0xff` after checking both ends are block aligned
//! (`check_offs_len`). It exercises every layer above the core —
//! partitions, the character device, `mtdblock`, flash filesystems —
//! on machines with no flash at all.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::{EccReport, MtdError, MtdGeometry, MtdInfo, MtdOps, MtdType, MTD_CAP_RAM};

/// `CONFIG_MTDRAM_TOTAL_SIZE` default: 4096 KiB.
pub const DEFAULT_TOTAL_SIZE: u64 = 4096 * 1024;
/// `CONFIG_MTDRAM_ERASE_SIZE` default: 128 KiB.
pub const DEFAULT_ERASE_SIZE: u32 = 128 * 1024;
/// `writebuf_size` module parameter default: 64 bytes.
pub const DEFAULT_WRITEBUF_SIZE: u32 = 64;
/// The device name Linux registers (`"mtdram test device"`).
pub const DEFAULT_NAME: &str = "mtdram test device";

/// The RAM backing store and its erase-block size.
#[derive(Debug)]
pub struct RamOps {
    data: IrqSafeSpinLock<Vec<u8>>,
    erasesize: u32,
}

impl RamOps {
    /// `size` bytes of erased (`0xff`) RAM in `erasesize` blocks.
    pub fn new(size: usize, erasesize: u32) -> Self {
        Self {
            data: IrqSafeSpinLock::new(vec![0xff; size]),
            erasesize,
        }
    }
}

impl MtdOps for RamOps {
    fn read(&self, from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError> {
        let data = self.data.lock();
        let from = from as usize;
        let src = data.get(from..from + buf.len()).ok_or(MtdError::Invalid)?;
        buf.copy_from_slice(src);
        Ok(EccReport::default())
    }

    fn write(&self, to: u64, buf: &[u8]) -> Result<(), MtdError> {
        let mut data = self.data.lock();
        let to = to as usize;
        let dst = data.get_mut(to..to + buf.len()).ok_or(MtdError::Invalid)?;
        dst.copy_from_slice(buf);
        Ok(())
    }

    fn erase(&self, addr: u64, len: u64) -> Result<(), MtdError> {
        let es = self.erasesize as u64;
        if es == 0 || addr % es != 0 || len % es != 0 {
            return Err(MtdError::Invalid);
        }
        let mut data = self.data.lock();
        let (addr, len) = (addr as usize, len as usize);
        data.get_mut(addr..addr + len)
            .ok_or(MtdError::Invalid)?
            .fill(0xff);
        Ok(())
    }
}

/// `mtdram_init_device()` without the registration: a RAM master of
/// `size` bytes. `size` must be a non-zero multiple of `erasesize`.
pub fn new_device(name: &str, size: u64, erasesize: u32) -> Result<Arc<MtdInfo>, MtdError> {
    if erasesize == 0 || size == 0 || size % erasesize as u64 != 0 || size > usize::MAX as u64 {
        return Err(MtdError::Invalid);
    }
    let geometry = MtdGeometry {
        mtd_type: MtdType::Ram,
        flags: MTD_CAP_RAM,
        size,
        erasesize,
        writesize: 1,
        writebufsize: DEFAULT_WRITEBUF_SIZE,
        oobsize: 0,
        oobavail: 0,
        erase_regions: Vec::new(),
        ecc_strength: 0,
        ecc_step_size: 0,
        bitflip_threshold: 0,
    };
    MtdInfo::new_master(
        name,
        geometry,
        narf_lib::sync::with_shared_alloc(|| Arc::new(RamOps::new(size as usize, erasesize))),
    )
}

/// `init_mtdram()`: create the device and publish it through
/// [`crate::partitions::device_parse_register`] (so `mtdparts=` can
/// partition it, as on Linux). `total_kib` and `erase_kib` are the
/// module parameters' units.
pub fn create(name: &str, total_kib: u64, erase_kib: u32) -> Result<Vec<Arc<MtdInfo>>, MtdError> {
    let size = total_kib.checked_mul(1024).ok_or(MtdError::Invalid)?;
    let erasesize = erase_kib.checked_mul(1024).ok_or(MtdError::Invalid)?;
    let dev = new_device(name, size, erasesize)?;
    crate::partitions::device_parse_register(
        &dev,
        None,
        &crate::partitions::ParserData::default(),
        &[],
    )
}
