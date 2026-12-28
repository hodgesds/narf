// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-stripe.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! The `striped` target: chunks dealt round-robin over several devices
//! (RAID 0, `lvcreate -i`).

use alloc::boxed::Box;
use narf_lib::tcb_arena::TcbArc;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU32, Ordering};

use super::{
    parse_sector, split_args, Discards, Limits, Span, StatusType, TableDevice, TableEvent, Target,
    TargetContext, SECTOR,
};
use crate::dm_crypt::{errno, CtrError};
use crate::registry::BlockIoError;

/// `DM_IO_ERROR_THRESHOLD`: errors on a device past which it raises no
/// further events.
const ERROR_THRESHOLD: u32 = 15;

struct Stripe {
    device: TcbArc<TableDevice>,
    start: u64,
    errors: AtomicU32,
}

struct Striped {
    stripes: Vec<Stripe>,
    /// Chunk size in sectors.
    chunk: u32,
    /// Sectors of the target on each device.
    width: u64,
    event: Arc<TableEvent>,
}

/// `kstrtouint(s, 10)`: an optional `+`, then digits.
fn parse_uint(s: &str) -> Option<u32> {
    let digits = s.strip_prefix('+').unwrap_or(s);
    parse_sector(digits).and_then(|v| u32::try_from(v).ok())
}

/// `stripe_ctr`: `<number of stripes> <chunk size> [<dev_path> <offset>]+`.
pub(super) fn ctr(
    context: &mut TargetContext<'_>,
    params: &str,
) -> Result<Box<dyn Target>, CtrError> {
    let inval = |message| CtrError::new(message, errno::EINVAL);
    let argv = split_args(params);
    let [stripes, chunk, destinations @ ..] = argv.as_slice() else {
        return Err(inval("Not enough arguments"));
    };
    let stripes = parse_uint(stripes)
        .filter(|n| *n != 0)
        .ok_or(inval("Invalid stripe count"))?;
    let chunk = parse_uint(chunk)
        .filter(|n| *n != 0)
        .ok_or(inval("Invalid chunk_size"))?;
    if context.len % u64::from(stripes) != 0 {
        return Err(inval("Target length not divisible by number of stripes"));
    }
    let width = context.len / u64::from(stripes);
    if width % u64::from(chunk) != 0 {
        return Err(inval("Target length not divisible by chunk size"));
    }
    if destinations.len() as u64 != 2 * u64::from(stripes) {
        return Err(inval("Not enough destinations specified"));
    }
    let bad = |errno| CtrError::new("Couldn't parse stripe destination", errno);
    let mut list = Vec::with_capacity(destinations.len() / 2);
    for pair in destinations.chunks_exact(2) {
        let start = parse_sector(&pair[1]).ok_or(bad(errno::EINVAL))?;
        list.push(Stripe {
            device: context.get_device(&pair[0]).map_err(bad)?,
            start,
            errors: AtomicU32::new(0),
        });
    }
    Ok(Box::new(Striped {
        stripes: list,
        chunk,
        width,
        event: context.event.clone(),
    }))
}

impl Striped {
    /// `stripe_map_sector`: the stripe a sector is on and its sector there.
    fn map(&self, sector: u64) -> (usize, u64) {
        let chunk = u64::from(self.chunk);
        let n = self.stripes.len() as u64;
        let index = sector / chunk;
        ((index % n) as usize, index / n * chunk + sector % chunk)
    }

    /// `stripe_map_range_sector`: where `sector`, the bound of a range,
    /// falls on `stripe`.
    fn bound_on(&self, sector: u64, stripe: usize) -> u64 {
        let (at, mapped) = self.map(sector);
        if at == stripe {
            return mapped;
        }
        let chunk = u64::from(self.chunk);
        let down = mapped - mapped % chunk;
        // Stripes before the bound's already hold their part of this row.
        if stripe < at {
            down + chunk
        } else {
            down
        }
    }

    /// `stripe_end_io`: count a failure against every stripe on the device
    /// that failed, and report it while the device is under the threshold. A
    /// write that `narf.disks` refuses says nothing about the device.
    fn end_io(
        &self,
        stripe: &Stripe,
        result: Result<(), BlockIoError>,
    ) -> Result<(), BlockIoError> {
        if result.is_err_and(|error| error != BlockIoError::ReadOnly) {
            for s in &self.stripes {
                if s.device.devt == stripe.device.devt
                    && s.errors.fetch_add(1, Ordering::Relaxed) + 1 < ERROR_THRESHOLD
                {
                    self.event.trigger();
                }
            }
        }
        result
    }

    /// Cut `bytes` from `sector` at chunk boundaries:
    /// `io(stripe, sector on its device, byte offset, bytes)`.
    fn chunks(
        &self,
        sector: u64,
        bytes: usize,
        mut io: impl FnMut(&Stripe, u64, usize, usize) -> Result<(), BlockIoError>,
    ) -> Result<(), BlockIoError> {
        let chunk = u64::from(self.chunk);
        let mut done = 0;
        while done < bytes {
            let at = sector + (done / SECTOR) as u64;
            let left = (chunk - at % chunk).min(((bytes - done) / SECTOR) as u64);
            let (index, mapped) = self.map(at);
            let stripe = &self.stripes[index];
            let to = stripe
                .start
                .checked_add(mapped)
                .ok_or(BlockIoError::OutOfRange)?;
            let n = left as usize * SECTOR;
            self.end_io(stripe, io(stripe, to, done, n))?;
            done += n;
        }
        Ok(())
    }
}

impl Target for Striped {
    fn name(&self) -> &'static str {
        "striped"
    }
    fn read(&self, sector: u64, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.chunks(sector, out.len(), |s, to, at, n| {
            s.device.read_sectors(to, &mut out[at..at + n])
        })
    }
    fn write(&self, sector: u64, data: &[u8], fua: bool) -> Result<(), BlockIoError> {
        self.chunks(sector, data.len(), |s, to, at, n| {
            s.device.write_sectors(to, &data[at..at + n], fua)
        })
    }
    /// One discard per stripe the range touches (`stripe_map_range`).
    fn discard(&self, sector: u64, sectors: u64) -> Result<(), BlockIoError> {
        for (index, stripe) in self.stripes.iter().enumerate() {
            let begin = self.bound_on(sector, index);
            let end = self.bound_on(sector + sectors, index);
            if begin < end {
                let to = stripe
                    .start
                    .checked_add(begin)
                    .ok_or(BlockIoError::OutOfRange)?;
                self.end_io(stripe, stripe.device.discard_sectors(to, end - begin))?;
            }
        }
        Ok(())
    }
    fn status(&self, kind: StatusType) -> String {
        let mut out = String::new();
        match kind {
            StatusType::Info => {
                let _ = write!(out, "{} ", self.stripes.len());
                for s in &self.stripes {
                    let _ = write!(out, "{} ", s.device.text());
                }
                out.push_str("1 ");
                for s in &self.stripes {
                    let failed = s.errors.load(Ordering::Relaxed) != 0;
                    out.push(if failed { 'D' } else { 'A' });
                }
            }
            StatusType::Table => {
                out = format!("{} {}", self.stripes.len(), self.chunk);
                for s in &self.stripes {
                    let _ = write!(out, " {} {}", s.device.text(), s.start);
                }
            }
        }
        out
    }
    fn spans(&self) -> Vec<Span<'_>> {
        self.stripes
            .iter()
            .map(|s| Span {
                device: &s.device,
                start: s.start,
                len: self.width,
            })
            .collect()
    }
    fn discards(&self) -> Discards {
        Discards::Devices
    }
    /// `stripe_io_hints`: a chunk is the minimum I/O, a full stripe the
    /// optimal one.
    fn io_hints(&self, limits: &mut Limits) {
        let min = self.chunk.checked_mul(SECTOR as u32);
        let opt = min.and_then(|m| m.checked_mul(u32::try_from(self.stripes.len()).ok()?));
        if let (Some(min), Some(opt)) = (min, opt) {
            limits.set_io_min(min);
            limits.io_opt = opt;
        }
    }
}
