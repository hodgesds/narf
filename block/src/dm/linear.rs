// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-linear.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! The `linear` target: a contiguous range of a device, what an ordinary
//! LVM logical volume is made of.

use alloc::boxed::Box;
use narf_lib::tcb_arena::TcbArc;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::{
    parse_sector, split_args, Discards, Span, StatusType, TableDevice, Target, TargetContext,
};
use crate::dm_crypt::{errno, CtrError};
use crate::registry::BlockIoError;

struct Linear {
    device: TcbArc<TableDevice>,
    start: u64,
    len: u64,
}

/// `linear_ctr`: `<dev_path> <offset>`.
pub(super) fn ctr(
    context: &mut TargetContext<'_>,
    params: &str,
) -> Result<Box<dyn Target>, CtrError> {
    let argv = split_args(params);
    let [path, start] = argv.as_slice() else {
        return Err(CtrError::new("Invalid argument count", errno::EINVAL));
    };
    let start = parse_sector(start).ok_or(CtrError::new("Invalid device sector", errno::EINVAL))?;
    Ok(Box::new(Linear {
        device: context.device(path)?,
        start,
        len: context.len,
    }))
}

impl Linear {
    /// `linear_map_sector`.
    fn map(&self, sector: u64) -> Result<u64, BlockIoError> {
        self.start
            .checked_add(sector)
            .ok_or(BlockIoError::OutOfRange)
    }
}

impl Target for Linear {
    fn name(&self) -> &'static str {
        "linear"
    }
    fn read(&self, sector: u64, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.device.read_sectors(self.map(sector)?, out)
    }
    fn write(&self, sector: u64, data: &[u8], fua: bool) -> Result<(), BlockIoError> {
        self.device.write_sectors(self.map(sector)?, data, fua)
    }
    fn discard(&self, sector: u64, sectors: u64) -> Result<(), BlockIoError> {
        self.device.discard_sectors(self.map(sector)?, sectors)
    }
    fn status(&self, kind: StatusType) -> String {
        match kind {
            StatusType::Info => String::new(),
            StatusType::Table => format!("{} {}", self.device.text(), self.start),
        }
    }
    fn spans(&self) -> Vec<Span<'_>> {
        alloc::vec![Span {
            device: &self.device,
            start: self.start,
            len: self.len,
        }]
    }
    fn discards(&self) -> Discards {
        Discards::Devices
    }
}
