// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright © 1999-2010 David Woodhouse <dwmw2@infradead.org>
// Copyright © 2000-2003 Nicolas Pitre <nico@fluxnic.net>
// Linux sources for portions of this file:
// - drivers/mtd/mtdblock.c (GPL-2.0-or-later): the erase-block
//   write cache (erase_write, write_cached_data, do_cached_write,
//   do_cached_read), mtdblock_open/flush/add_mtd.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdblock.c
//   Original authors: David Woodhouse, Nicolas Pitre
// - drivers/mtd/mtd_blkdevs.c (GPL-2.0-or-later): which devices get
//   a block device (blktrans_notify_add), 512-byte sectors, the
//   write-cache flag, read-only disks.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtd_blkdevs.c
//   Original authors: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `mtdblock`: a 512-byte-sector block device over every MTD device
//! (`/dev/mtdblockN`), for mounting a read-mostly filesystem such as
//! squashfs or cramfs straight from flash.
//!
//! Flash cannot rewrite a sector in place, so a write that covers
//! only part of an erase block goes through a one-block cache: the
//! block is read in, changed in memory, and erased and programmed
//! back when a write moves to another block or on a flush. A write
//! that covers a whole erase block is erased and programmed at once.
//! Devices without erase (`MTD_NO_ERASE`, like RAM) are written
//! directly. The cache makes the disk a write-back one, so it
//! advertises a volatile write cache and a real flush.
//!
//! Every device but `MTD_ABSENT` and UBI volumes gets one, read-only
//! when the MTD device lacks `MTD_WRITEABLE`. NAND works but ignores
//! bad blocks, as in Linux (which warns and suggests UBI block).
//!
//! LINUX-GAP: the disks are registry block devices, so they take the
//! extended major 259 instead of `MTD_BLOCK_MAJOR` (31); there is no
//! open/release hook, so a dirty cache block is written back on flush
//! (which `sync`, `fsync` and unmount issue) or when the MTD device
//! goes, not on the last close.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use narf_lib::tcb_arena::{TcbArc, TcbVec};

use narf_block::registry::{
    register_block_device, unregister_block_device, BlockCaps, BlockDeviceSync, BlockIoError,
};
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::device_lock::DeviceLock;

use crate::{MtdError, MtdInfo, MtdType, MTD_NO_ERASE, MTD_WRITEABLE};

/// `mtdblock_tr.blksize`.
pub const SECTOR_SIZE: u32 = 512;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CacheState {
    Empty,
    Clean,
    Dirty,
}

struct Cache {
    /// `cache_size`: the erase size, or 0 for a device written
    /// directly.
    sect_size: u32,
    data: Vec<u8>,
    offset: u64,
    state: CacheState,
}

/// One `mtdblk_dev`.
pub struct MtdBlock {
    mtd: Arc<MtdInfo>,
    cache: DeviceLock<Cache>,
}

impl core::fmt::Debug for MtdBlock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MtdBlock")
            .field("mtd", &self.mtd.name())
            .finish_non_exhaustive()
    }
}

fn io_err(e: MtdError) -> BlockIoError {
    match e {
        MtdError::ReadOnly => BlockIoError::ReadOnly,
        MtdError::NoDevice => BlockIoError::DeviceRemoved,
        _ => BlockIoError::DriverError,
    }
}

/// `mtd_read()` that accepts corrected bitflips and wants every byte.
fn read_exact(mtd: &MtdInfo, pos: u64, buf: &mut [u8]) -> Result<(), MtdError> {
    mtd.read(pos, buf).map(|_| ())
}

/// `erase_write()`: erase `[pos, pos + buf.len())` and program it.
fn erase_write(mtd: &MtdInfo, pos: u64, buf: &[u8]) -> Result<(), MtdError> {
    if let Err(e) = mtd.erase(pos, buf.len() as u64) {
        narf_console::klog!(
            "mtdblock: erase of region [0x{:x}, 0x{:x}] on \"{}\" failed",
            pos,
            buf.len(),
            mtd.name()
        );
        return Err(e);
    }
    match mtd.write(pos, buf)? {
        n if n == buf.len() => Ok(()),
        _ => Err(MtdError::Io),
    }
}

impl MtdBlock {
    /// `mtdblock_add_mtd()` + `mtdblock_open()`'s cache setup.
    pub fn new(mtd: Arc<MtdInfo>) -> Self {
        let sect_size = if mtd.flags() & MTD_NO_ERASE == 0 {
            mtd.erasesize()
        } else {
            0
        };
        Self {
            mtd,
            cache: DeviceLock::new(Cache {
                sect_size,
                data: Vec::new(),
                offset: 0,
                state: CacheState::Empty,
            }),
        }
    }

    /// The MTD device.
    pub fn mtd(&self) -> &Arc<MtdInfo> {
        &self.mtd
    }

    /// `write_cached_data()`.
    fn write_cached(&self, c: &mut Cache) -> Result<(), MtdError> {
        if c.state != CacheState::Dirty {
            return Ok(());
        }
        let ret = erase_write(&self.mtd, c.offset, &c.data);
        // On success, and on an I/O error (a bad block), forget the
        // block: retrying would only fail again.
        if matches!(
            ret,
            Ok(()) | Err(MtdError::Io) | Err(MtdError::EraseFailed { .. })
        ) {
            c.state = CacheState::Empty;
        }
        ret
    }

    /// `do_cached_write()`.
    fn cached_write(&self, mut pos: u64, mut buf: &[u8]) -> Result<(), MtdError> {
        let mut c = self.cache.lock();
        let sect = c.sect_size as u64;
        if sect == 0 {
            return self.mtd.write(pos, buf).map(|_| ());
        }
        while !buf.is_empty() {
            let sect_start = pos / sect * sect;
            let offset = (pos - sect_start) as usize;
            let size = ((sect as usize) - offset).min(buf.len());
            if size as u64 == sect {
                // A whole erase block: no need for the cache, which
                // may still serve other partial writes.
                erase_write(&self.mtd, pos, &buf[..size])?;
            } else {
                if c.state == CacheState::Dirty && c.offset != sect_start {
                    self.write_cached(&mut c)?;
                }
                if c.state == CacheState::Empty || c.offset != sect_start {
                    c.state = CacheState::Empty;
                    if c.data.len() != sect as usize {
                        c.data = vec![0; sect as usize];
                    }
                    read_exact(&self.mtd, sect_start, &mut c.data)?;
                    c.offset = sect_start;
                    c.state = CacheState::Clean;
                }
                c.data[offset..offset + size].copy_from_slice(&buf[..size]);
                c.state = CacheState::Dirty;
            }
            buf = &buf[size..];
            pos += size as u64;
        }
        Ok(())
    }

    /// `do_cached_read()`.
    fn cached_read(&self, mut pos: u64, mut buf: &mut [u8]) -> Result<(), MtdError> {
        let c = self.cache.lock();
        let sect = c.sect_size as u64;
        if sect == 0 {
            return read_exact(&self.mtd, pos, buf);
        }
        while !buf.is_empty() {
            let sect_start = pos / sect * sect;
            let offset = (pos - sect_start) as usize;
            let size = ((sect as usize) - offset).min(buf.len());
            let (head, rest) = buf.split_at_mut(size);
            if c.state != CacheState::Empty && c.offset == sect_start {
                head.copy_from_slice(&c.data[offset..offset + size]);
            } else {
                read_exact(&self.mtd, pos, head)?;
            }
            buf = rest;
            pos += size as u64;
        }
        Ok(())
    }

    fn range(&self, lba: u64, n_blocks: u16, have: usize) -> Result<(u64, usize), BlockIoError> {
        let len = n_blocks as usize * SECTOR_SIZE as usize;
        if have < len {
            return Err(BlockIoError::BufferTooSmall);
        }
        match lba.checked_add(n_blocks as u64) {
            Some(end) if end <= self.capacity() => Ok((lba * SECTOR_SIZE as u64, len)),
            _ => Err(BlockIoError::OutOfRange),
        }
    }

    /// Whether a dirty erase block is waiting for write-back.
    pub fn has_dirty_cache(&self) -> bool {
        self.cache.lock().state == CacheState::Dirty
    }
}

impl BlockDeviceSync for MtdBlock {
    fn lba_size(&self) -> u32 {
        SECTOR_SIZE
    }

    fn capacity(&self) -> u64 {
        self.mtd.size() >> 9
    }

    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let (pos, len) = self.range(lba, n_blocks, out.len())?;
        self.cached_read(pos, &mut out[..len]).map_err(io_err)
    }

    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        if self.is_read_only() {
            return Err(BlockIoError::ReadOnly);
        }
        let (pos, len) = self.range(lba, n_blocks, data.len())?;
        self.cached_write(pos, &data[..len]).map_err(io_err)
    }

    fn is_read_only(&self) -> bool {
        self.mtd.flags() & MTD_WRITEABLE == 0
    }

    /// `mtdblock_flush()`: write the cached block back, then sync.
    fn flush(&self) -> Result<(), BlockIoError> {
        let ret = {
            let mut c = self.cache.lock();
            self.write_cached(&mut c)
        };
        self.mtd.sync();
        ret.map_err(io_err)
    }

    fn has_real_flush(&self) -> bool {
        true
    }

    /// `BLK_FEAT_WRITE_CACHE` (mtdblock has a flush); no native FUA.
    fn capabilities(&self) -> BlockCaps {
        BlockCaps {
            volatile_cache: true,
            fua: false,
        }
    }
}

/// `blktrans_notify_add()`'s filter.
pub fn wants(mtd: &MtdInfo) -> bool {
    !matches!(mtd.mtd_type(), MtdType::Absent | MtdType::UbiVolume)
}

struct Disk {
    mtd: Arc<MtdInfo>,
    dev: TcbArc<MtdBlock>,
    name: &'static str,
}

static DISKS: IrqSafeSpinLock<TcbVec<Disk>> = IrqSafeSpinLock::new(TcbVec::new());

/// `mtdblock_add_mtd()`: register `mtdblockN` for a new MTD device.
pub(crate) fn device_added(mtd: &Arc<MtdInfo>) {
    let Ok(index) = u32::try_from(mtd.index()) else {
        return;
    };
    if !wants(mtd) {
        return;
    }
    if mtd.mtd_type().is_nand() {
        narf_console::klog!(
            "mtdblock: MTD device '{}' is NAND, please consider using UBI block devices instead.",
            mtd.name()
        );
    }
    let dev = TcbArc::new(MtdBlock::new(mtd.clone()));
    // Registry names are 'static; a device index comes back only
    // after its device went, so this leaks one short string per
    // re-registration.
    let name: &'static str = Box::leak(String::into_boxed_str(format!("mtdblock{index}")));
    {
        let mut disks = DISKS.lock();
        if disks.iter().any(|d| Arc::ptr_eq(&d.mtd, mtd)) {
            return;
        }
        disks.push(Disk {
            mtd: mtd.clone(),
            dev: dev.clone(),
            name,
        });
    }
    register_block_device(name, dev);
}

/// `mtdblock_remove_dev()`: write back the cache and drop the disk.
pub(crate) fn device_removed(mtd: &Arc<MtdInfo>) {
    let disk = {
        let mut disks = DISKS.lock();
        let Some(i) = disks.iter().position(|d| Arc::ptr_eq(&d.mtd, mtd)) else {
            return;
        };
        disks.remove(i)
    };
    unregister_block_device(disk.name);
    let _ = disk.dev.flush();
}
