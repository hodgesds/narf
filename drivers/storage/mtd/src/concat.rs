// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2002 Robert Kaiser <rkaiser@sysgo.de>
// Copyright (C) 2002-2010 David Woodhouse <dwmw2@infradead.org>
// Linux sources for portions of this file:
// - drivers/mtd/mtdconcat.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdconcat.c
//   Original authors: Robert Kaiser, David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `mtd_concat_create()`: several MTD devices joined end to end into
//! one virtual device.
//!
//! `physmap` uses it when a flash node has more than one `reg` bank
//! (QEMU's aarch64 `virt` board has two 64 MiB banks). The rules are
//! `mtdconcat.c`'s:
//!
//! - every subdevice has the same type, write size and OOB geometry;
//!   flags other than `MTD_WRITEABLE` must agree, and the concat is
//!   writeable when any subdevice is;
//! - when every subdevice erases in blocks of one size the concat is
//!   uniform (no erase regions); otherwise consecutive runs of one
//!   block size become the concat's erase regions;
//! - the write-buffer size is the first subdevice's.
//!
//! Requests are split at subdevice boundaries and passed to each
//! subdevice's own checks, so a write to a read-only subdevice still
//! fails with `-EROFS`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::{EccReport, EraseRegion, MtdError, MtdGeometry, MtdInfo, MtdOps, MTD_WRITEABLE};

/// The operations of a concatenated device (`struct mtd_concat`).
#[derive(Debug)]
pub struct Concat {
    subdev: Vec<Arc<MtdInfo>>,
}

impl Concat {
    /// The pieces of `[ofs, ofs + len)` that fall in each subdevice:
    /// `(subdevice, offset in it, length, offset of the piece in the
    /// request)`.
    fn split(&self, ofs: u64, len: u64) -> Vec<(&Arc<MtdInfo>, u64, u64, u64)> {
        let mut out = Vec::new();
        let mut base = 0u64;
        let end = ofs + len;
        for sub in &self.subdev {
            let sub_end = base + sub.size();
            if end <= base {
                break;
            }
            if ofs < sub_end {
                let from = ofs.max(base);
                let to = end.min(sub_end);
                out.push((sub, from - base, to - from, from - ofs));
            }
            base = sub_end;
        }
        out
    }
}

impl MtdOps for Concat {
    fn read(&self, from: u64, buf: &mut [u8]) -> Result<EccReport, MtdError> {
        let mut total = EccReport::default();
        for (sub, ofs, len, at) in self.split(from, buf.len() as u64) {
            let piece = &mut buf[at as usize..(at + len) as usize];
            // Subdevices are unregistered masters at offset 0, so
            // their driver hooks take subdevice offsets directly;
            // calling them keeps the ECC counts for the concat's own
            // statistics (concat_read() sums them the same way).
            let r = sub.ops().read(ofs, piece)?;
            total.max_bitflips = total.max_bitflips.max(r.max_bitflips);
            total.corrected = total.corrected.saturating_add(r.corrected);
            total.failed = total.failed.saturating_add(r.failed);
        }
        Ok(total)
    }

    fn write(&self, to: u64, buf: &[u8]) -> Result<(), MtdError> {
        for (sub, ofs, len, at) in self.split(to, buf.len() as u64) {
            sub.write(ofs, &buf[at as usize..(at + len) as usize])?;
        }
        Ok(())
    }

    fn erase(&self, addr: u64, len: u64) -> Result<(), MtdError> {
        let pieces = self.split(addr, len);
        // concat_erase() checks the whole request against the
        // concat's erase regions before touching any block.
        for (sub, ofs, plen, _) in &pieces {
            sub.check_erase_alignment(*ofs, *plen)?;
        }
        for (sub, ofs, plen, at) in pieces {
            match sub.erase(ofs, plen) {
                Ok(()) => {}
                Err(MtdError::EraseFailed { fail_addr }) => {
                    return Err(MtdError::EraseFailed {
                        fail_addr: addr + at + (fail_addr - ofs),
                    })
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn lock(&self, ofs: u64, len: u64) -> Result<(), MtdError> {
        for (sub, o, l, _) in self.split(ofs, len) {
            sub.lock(o, l)?;
        }
        Ok(())
    }

    fn unlock(&self, ofs: u64, len: u64) -> Result<(), MtdError> {
        for (sub, o, l, _) in self.split(ofs, len) {
            sub.unlock(o, l)?;
        }
        Ok(())
    }

    fn is_locked(&self, ofs: u64, len: u64) -> Result<bool, MtdError> {
        // concat_is_locked(): the first subdevice that reports a lock
        // answers for the whole range.
        for (sub, o, l, _) in self.split(ofs, len) {
            if sub.is_locked(o, l)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn sync(&self) {
        for sub in &self.subdev {
            sub.sync();
        }
    }
}

/// The erase layout of one subdevice as `(erasesize, numblocks)`
/// runs.
fn layout(sub: &MtdInfo) -> Vec<(u32, u32)> {
    if sub.erase_regions().is_empty() {
        let es = sub.erasesize();
        let n = if es == 0 {
            0
        } else {
            (sub.size() / es as u64) as u32
        };
        alloc::vec![(es, n)]
    } else {
        sub.erase_regions()
            .iter()
            .map(|r| (r.erasesize, r.numblocks))
            .collect()
    }
}

/// `mtd_concat_create()`: join `subdev` (unregistered masters) into
/// one master called `name`. A single subdevice is refused, as
/// `physmap` never concatenates one bank.
pub fn create(subdev: Vec<Arc<MtdInfo>>, name: &str) -> Result<Arc<MtdInfo>, MtdError> {
    let first = subdev.first().ok_or(MtdError::Invalid)?.clone();
    if subdev.len() < 2 {
        return Err(MtdError::Invalid);
    }
    let mut flags = first.flags();
    let mut size = 0u64;
    for sub in &subdev {
        if sub.is_partition() {
            return Err(MtdError::Invalid);
        }
        if sub.mtd_type() != first.mtd_type()
            || sub.writesize() != first.writesize()
            || sub.oobsize() != first.oobsize()
            || sub.oobavail() != first.oobavail()
        {
            return Err(MtdError::Invalid);
        }
        // "Expect all flags except MTD_WRITEABLE to be equal on all
        // subdevices."
        if (flags ^ sub.flags()) & !MTD_WRITEABLE != 0 {
            return Err(MtdError::Invalid);
        }
        flags |= sub.flags() & MTD_WRITEABLE;
        size = size.checked_add(sub.size()).ok_or(MtdError::Invalid)?;
    }

    // Merge consecutive runs of one erase size across all subdevices.
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for sub in &subdev {
        for (es, n) in layout(sub) {
            match runs.last_mut() {
                Some((last_es, last_n)) if *last_es == es => {
                    *last_n = last_n.checked_add(n).ok_or(MtdError::Invalid)?
                }
                _ => runs.push((es, n)),
            }
        }
    }
    let max_erasesize = runs.iter().map(|r| r.0).max().unwrap_or(0);
    let erase_regions = if runs.len() == 1 {
        Vec::new()
    } else {
        let mut at = 0u64;
        runs.iter()
            .map(|&(erasesize, numblocks)| {
                let r = EraseRegion {
                    offset: at,
                    erasesize,
                    numblocks,
                };
                at = r.end();
                r
            })
            .collect()
    };

    let geometry = MtdGeometry {
        mtd_type: first.mtd_type(),
        flags,
        size,
        erasesize: max_erasesize,
        writesize: first.writesize(),
        writebufsize: first.writebufsize(),
        oobsize: first.oobsize(),
        oobavail: first.oobavail(),
        erase_regions,
        ecc_strength: first.ecc_strength(),
        ecc_step_size: first.ecc_step_size(),
        bitflip_threshold: first.bitflip_threshold(),
    };
    let ops = narf_lib::sync::shared_arc(Concat { subdev });
    MtdInfo::new_master(name, geometry, ops)
}
