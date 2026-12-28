// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-crypt.c (crypt_status,
// crypt_io_hints), v6.8.
// Linux kernel credits: see LICENSES.md.

//! The `crypt` target: [`crate::dm_crypt`]'s encrypted device as a target of
//! a table.

use alloc::boxed::Box;
use narf_lib::tcb_arena::{TcbArc};
use alloc::string::String;
use alloc::vec::Vec;

use super::{Discards, Limits, Span, StatusType, TableDevice, Target, TargetContext, SECTOR};
use crate::dm_crypt::{crypt_ctr, CtrError, DEVICE_LOOKUP};
use crate::encrypted::EncryptedBlockDevice;
use crate::registry::{BlockDeviceSync, BlockIoError};

pub(super) struct CryptTarget {
    crypt: EncryptedBlockDevice,
    device: TcbArc<TableDevice>,
}

/// `crypt_ctr`. The parameters hold the key: they are parsed in place, never
/// copied.
pub(super) fn ctr(
    context: &mut TargetContext<'_>,
    params: &str,
) -> Result<Box<dyn Target>, CtrError> {
    let (crypt, device) = crypt_ctr(params, context.len, |path| {
        let device = context
            .get_device(path)
            .map_err(|errno| CtrError::new(DEVICE_LOOKUP, errno))?;
        Ok((device.clone() as TcbArc<dyn BlockDeviceSync>, device))
    })?;
    Ok(Box::new(CryptTarget::new(crypt, device)))
}

impl CryptTarget {
    pub(super) fn new(crypt: EncryptedBlockDevice, device: TcbArc<TableDevice>) -> Self {
        Self { crypt, device }
    }

    /// The target's length in sectors.
    pub(super) fn sectors(&self) -> u64 {
        self.crypt.dm_crypt_params().length_sectors
    }

    /// `sectors` as blocks of the encrypted device.
    fn blocks(&self, sectors: u64) -> Result<u64, BlockIoError> {
        let scale = u64::from(self.crypt.lba_size()) / SECTOR as u64;
        if sectors % scale != 0 {
            return Err(BlockIoError::DriverError);
        }
        Ok(sectors / scale)
    }

    /// Cut `bytes` from `sector` into calls the encrypted device takes:
    /// `io(lba, blocks, byte offset, bytes)`.
    fn pieces(
        &self,
        sector: u64,
        bytes: usize,
        mut io: impl FnMut(u64, u16, usize, usize) -> Result<(), BlockIoError>,
    ) -> Result<(), BlockIoError> {
        let mut lba = self.blocks(sector)?;
        let blocks = self.blocks((bytes / SECTOR) as u64)?;
        let lbs = self.crypt.lba_size() as usize;
        let end = lba + blocks;
        let mut done = 0;
        while lba < end {
            let n = (end - lba).min(u64::from(u16::MAX));
            let len = n as usize * lbs;
            io(lba, n as u16, done, len)?;
            lba += n;
            done += len;
        }
        Ok(())
    }
}

impl Target for CryptTarget {
    fn name(&self) -> &'static str {
        "crypt"
    }
    fn read(&self, sector: u64, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.pieces(sector, out.len(), |lba, n, at, len| {
            self.crypt.read(lba, n, &mut out[at..at + len])
        })
    }
    fn write(&self, sector: u64, data: &[u8], fua: bool) -> Result<(), BlockIoError> {
        self.pieces(sector, data.len(), |lba, n, at, len| {
            let piece = &data[at..at + len];
            if fua {
                self.crypt.write_fua(lba, n, piece)
            } else {
                self.crypt.write(lba, n, piece)
            }
        })
    }
    fn discard(&self, sector: u64, sectors: u64) -> Result<(), BlockIoError> {
        self.crypt.trim(self.blocks(sector)?, self.blocks(sectors)?)
    }
    /// The key is redacted ([`crate::dm_crypt::CryptTableInfo::status`]).
    fn status(&self, kind: StatusType) -> String {
        match kind {
            StatusType::Info => String::new(),
            StatusType::Table => self.crypt.table_status(&self.device.text()),
        }
    }
    fn spans(&self) -> Vec<Span<'_>> {
        let params = self.crypt.dm_crypt_params();
        alloc::vec![Span {
            device: &self.device,
            start: params.data_offset_sectors,
            len: params.length_sectors,
        }]
    }
    fn discards(&self) -> Discards {
        if self.crypt.table_info().features.allow_discards {
            Discards::Devices
        } else {
            Discards::Never
        }
    }
    /// `crypt_io_hints`: requests must be whole encryption sectors.
    fn io_hints(&self, limits: &mut Limits) {
        limits.logical_block_size = limits.logical_block_size.max(self.crypt.lba_size());
        limits.physical_block_size = limits.physical_block_size.max(limits.logical_block_size);
        limits.io_min = limits.io_min.max(limits.physical_block_size);
    }
    fn as_crypt(&self) -> Option<&EncryptedBlockDevice> {
        Some(&self.crypt)
    }
}
