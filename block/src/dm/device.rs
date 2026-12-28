// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-table.c (dm_get_device),
// drivers/md/dm.c (dm_get_table_device), v6.8.
// Linux kernel credits: see LICENSES.md.

//! A device a table maps onto (`struct dm_dev`), addressed in the 512-byte
//! sectors tables use.

use alloc::format;
use narf_lib::tcb_arena::{TcbArc};
use alloc::string::String;
use alloc::sync::Arc;

use crate::blk_crypto::{CryptoProfile, InlineCrypt};
use crate::disk_policy::DevId;
use crate::registry::{BlockCaps, BlockDeviceSync, BlockIoError};
use crate::topology::BlockTopology;
use crate::BlockQueue;

/// One device of a table. Targets share it: a table holds the registered
/// device once however many of its targets use it, so the device's holder
/// count is the number of tables, not of segments.
pub struct TableDevice {
    dev: TcbArc<dyn BlockDeviceSync>,
    /// Registry name.
    pub name: &'static str,
    /// Linux `dev_t` (huge encoding).
    pub devt: u64,
    /// The registration this handle was opened on.
    pub id: DevId,
    /// The table has the device open (`dm_get_device`).
    _opener: Option<crate::Opener>,
}

impl core::fmt::Debug for TableDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TableDevice")
            .field("name", &self.name)
            .field("devt", &self.devt)
            .finish_non_exhaustive()
    }
}

/// `major:minor` of a huge-encoded `dev_t` (`format_dev_t`).
pub fn devt_text(devt: u64) -> String {
    format!(
        "{}:{}",
        (devt >> 8) & 0xfff,
        (devt & 0xff) | ((devt >> 12) & 0xfffff00)
    )
}

impl TableDevice {
    /// A handle on the registered device `dev`.
    pub fn new(
        dev: TcbArc<dyn BlockDeviceSync>,
        name: &'static str,
        devt: u64,
        id: DevId,
    ) -> TcbArc<Self> {
        TcbArc::new(Self {
            _opener: dev.open(),
            dev,
            name,
            devt,
            id,
        })
    }

    /// `dm_dev::name`, as status lines print it.
    pub fn text(&self) -> String {
        devt_text(self.devt)
    }

    /// Sectors per logical block.
    fn scale(&self) -> u64 {
        u64::from(self.dev.lba_size() / 512).max(1)
    }

    /// Size in sectors (`bdev_nr_sectors`).
    pub fn sectors(&self) -> u64 {
        self.dev.capacity().saturating_mul(self.scale())
    }

    /// Whether `sectors` from `sector` lie on the device (`bio_check_eod`):
    /// it may have shrunk since the table was made.
    fn check_end(&self, sector: u64, sectors: u64) -> Result<(), BlockIoError> {
        match sector.checked_add(sectors) {
            Some(end) if end <= self.sectors() => Ok(()),
            _ => Err(BlockIoError::OutOfRange),
        }
    }

    /// Run `io(lba, blocks, byte offset)` over `bytes` at `sector`, in the
    /// pieces one device call can carry.
    fn pieces(
        &self,
        sector: u64,
        bytes: usize,
        mut io: impl FnMut(u64, u16, usize) -> Result<(), BlockIoError>,
    ) -> Result<(), BlockIoError> {
        let scale = self.scale();
        let lbs = scale as usize * 512;
        if sector % scale != 0 || bytes % lbs != 0 {
            return Err(BlockIoError::DriverError);
        }
        self.check_end(sector, (bytes / 512) as u64)?;
        let mut lba = sector / scale;
        let mut done = 0;
        while done < bytes {
            let blocks = ((bytes - done) / lbs).min(usize::from(u16::MAX));
            io(lba, blocks as u16, done)?;
            lba += blocks as u64;
            done += blocks * lbs;
        }
        Ok(())
    }

    /// Read `out` from `sector`.
    pub fn read_sectors(&self, sector: u64, out: &mut [u8]) -> Result<(), BlockIoError> {
        let lbs = self.scale() as usize * 512;
        self.pieces(sector, out.len(), |lba, blocks, at| {
            self.dev
                .read(lba, blocks, &mut out[at..at + usize::from(blocks) * lbs])
        })
    }

    /// Write `data` at `sector`, durably when `fua`.
    pub fn write_sectors(&self, sector: u64, data: &[u8], fua: bool) -> Result<(), BlockIoError> {
        let lbs = self.scale() as usize * 512;
        self.pieces(sector, data.len(), |lba, blocks, at| {
            let piece = &data[at..at + usize::from(blocks) * lbs];
            if fua {
                self.dev.write_fua(lba, blocks, piece)
            } else {
                self.dev.write(lba, blocks, piece)
            }
        })
    }

    /// Discard `sectors` from `sector`.
    pub fn discard_sectors(&self, sector: u64, sectors: u64) -> Result<(), BlockIoError> {
        let scale = self.scale();
        if sector % scale != 0 || sectors % scale != 0 {
            return Err(BlockIoError::DriverError);
        }
        self.check_end(sector, sectors)?;
        self.dev.trim(sector / scale, sectors / scale)
    }
}

/// The device itself, for a target that takes a whole block device (crypt).
impl BlockDeviceSync for TableDevice {
    fn accounts_process_io(&self) -> bool {
        self.dev.accounts_process_io()
    }
    fn lba_size(&self) -> u32 {
        self.dev.lba_size()
    }
    fn capacity(&self) -> u64 {
        self.dev.capacity()
    }
    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.dev.read(lba, n_blocks, out)
    }
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.dev.write(lba, n_blocks, data)
    }
    fn is_read_only(&self) -> bool {
        self.dev.is_read_only()
    }
    fn open(&self) -> Option<crate::Opener> {
        self.dev.open()
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        self.dev.flush()
    }
    fn has_real_flush(&self) -> bool {
        self.dev.has_real_flush()
    }
    /// The device's below.
    fn held_back(&self) -> Option<crate::registry::HeldBack> {
        self.dev.held_back()
    }
    fn is_suspended(&self) -> bool {
        self.dev.is_suspended()
    }
    fn capabilities(&self) -> BlockCaps {
        self.dev.capabilities()
    }
    fn write_fua(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.dev.write_fua(lba, n_blocks, data)
    }
    fn queue(&self) -> Option<Arc<dyn BlockQueue>> {
        self.dev.queue()
    }
    fn supports_trim(&self) -> bool {
        self.dev.supports_trim()
    }
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        self.dev.trim(lba, n_blocks)
    }
    fn topology(&self) -> BlockTopology {
        self.dev.topology()
    }
    fn crypto_profile(&self) -> Option<Arc<CryptoProfile>> {
        self.dev.crypto_profile()
    }
    fn inline_crypt_io(
        &self,
        write: bool,
        lba: u64,
        n_blocks: u16,
        data: &mut [u8],
        crypt: &InlineCrypt,
    ) -> Result<(), BlockIoError> {
        self.dev.inline_crypt_io(write, lba, n_blocks, data, crypt)
    }
}
