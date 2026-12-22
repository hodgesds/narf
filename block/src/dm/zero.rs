// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-zero.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! The `zero` target: reads as zeroes and drops writes, like `/dev/zero`.

use alloc::boxed::Box;
use alloc::string::String;

use super::{split_args, Discards, Limits, StatusType, Target, TargetContext};
use crate::dm_crypt::{errno, CtrError};
use crate::registry::BlockIoError;

struct Zero;

/// `zero_ctr`: no arguments.
pub(super) fn ctr(_: &mut TargetContext<'_>, params: &str) -> Result<Box<dyn Target>, CtrError> {
    if !split_args(params).is_empty() {
        return Err(CtrError::new("No arguments required", errno::EINVAL));
    }
    Ok(Box::new(Zero))
}

/// `zero_io_hints` and `io_err_io_hints`: discards of any size.
pub(super) fn any_discard(limits: &mut Limits) {
    limits.max_discard_sectors = u32::MAX;
    limits.discard_granularity = 512;
}

impl Target for Zero {
    fn name(&self) -> &'static str {
        "zero"
    }
    fn read(&self, _sector: u64, out: &mut [u8]) -> Result<(), BlockIoError> {
        out.fill(0);
        Ok(())
    }
    fn write(&self, _sector: u64, _data: &[u8], _fua: bool) -> Result<(), BlockIoError> {
        Ok(())
    }
    fn discard(&self, _sector: u64, _sectors: u64) -> Result<(), BlockIoError> {
        Ok(())
    }
    fn status(&self, _kind: StatusType) -> String {
        String::new()
    }
    /// `zero_target` has no `iterate_devices`.
    fn lists_devices(&self) -> bool {
        false
    }
    fn discards(&self) -> Discards {
        Discards::Always
    }
    fn io_hints(&self, limits: &mut Limits) {
        any_discard(limits);
    }
}
