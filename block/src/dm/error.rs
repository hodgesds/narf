// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-target.c (io_err_*), v6.8.
// Linux kernel credits: see LICENSES.md.

//! The `error` target: fails every request. LVM maps the missing parts of a
//! partial volume with it, and `dmsetup wipe_table` a device's whole table.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use super::zero::any_discard;
use super::{
    parse_sector, split_args, Discards, Limits, Span, StatusType, TableDevice, Target,
    TargetContext,
};
use crate::dm_crypt::{errno, CtrError};
use crate::registry::BlockIoError;

struct Failing {
    /// The device whose limits it takes, and the start sector there.
    backing: Option<(TcbArc<TableDevice>, u64)>,
    len: u64,
}

/// `io_err_ctr`: `<dev_path> <offset>`, or anything else, which is ignored.
pub(super) fn ctr(
    context: &mut TargetContext<'_>,
    params: &str,
) -> Result<Box<dyn Target>, CtrError> {
    let argv = split_args(params);
    let backing = match argv.as_slice() {
        [path, start] => {
            let start =
                parse_sector(start).ok_or(CtrError::new("Invalid device sector", errno::EINVAL))?;
            Some((context.device(path)?, start))
        }
        _ => None,
    };
    Ok(Box::new(Failing {
        backing,
        len: context.len,
    }))
}

impl Target for Failing {
    fn name(&self) -> &'static str {
        "error"
    }
    fn read(&self, _sector: u64, _out: &mut [u8]) -> Result<(), BlockIoError> {
        Err(BlockIoError::DriverError)
    }
    fn write(&self, _sector: u64, _data: &[u8], _fua: bool) -> Result<(), BlockIoError> {
        Err(BlockIoError::DriverError)
    }
    fn discard(&self, _sector: u64, _sectors: u64) -> Result<(), BlockIoError> {
        Err(BlockIoError::DriverError)
    }
    fn status(&self, _kind: StatusType) -> String {
        String::new()
    }
    fn spans(&self) -> Vec<Span<'_>> {
        self.backing
            .iter()
            .map(|(device, start)| Span {
                device,
                start: *start,
                len: self.len,
            })
            .collect()
    }
    /// Discards fail with an I/O error rather than being unsupported.
    fn discards(&self) -> Discards {
        Discards::Always
    }
    fn flushes(&self) -> bool {
        false
    }
    fn io_hints(&self, limits: &mut Limits) {
        any_discard(limits);
    }
}
