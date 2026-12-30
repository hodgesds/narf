// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright © 1999-2010 David Woodhouse <dwmw2@infradead.org>
// Linux sources for portions of this file:
// - drivers/mtd/mtdchar.c (GPL-2.0-or-later): mtdchar_open/read/
//   write/lseek/ioctl, mtdchar_readoob/writeoob, the MEMREAD and
//   MEMWRITE request loops.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdchar.c
//   Original authors: David Woodhouse
// - include/uapi/mtd/mtd-abi.h (GPL-2.0-or-later WITH Linux-syscall-note):
//   ioctl numbers and the user structures.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/uapi/mtd/mtd-abi.h
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `/dev/mtdN` and `/dev/mtdNro`: character major 90, minors `2N`
//! and `2N + 1` (`MTD_CHAR_MAJOR`, `mtdchar.c`).
//!
//! - `open` of an `ro` node, or of a device without `MTD_WRITEABLE`,
//!   for writing is `EACCES`; an unregistered or `MTD_ABSENT` device
//!   is `ENODEV`. Closing a descriptor opened for writing syncs.
//! - `read` stops at the end of the device and returns the data even
//!   when ECC reported a corrected (`EUCLEAN`) or uncorrectable
//!   (`EBADMSG`) error, as the NAND tools expect. `write` at the end
//!   is `ENOSPC` and is clipped to the device otherwise.
//! - `lseek` is `fixed_size_llseek()` over the device size.
//! - The ioctls of `mtd-abi.h`: `MEMGETINFO`, `MEMERASE(64)`,
//!   `MEM{READ,WRITE}OOB(64)`, `MEMREAD`, `MEMWRITE`, `MEMLOCK`,
//!   `MEMUNLOCK`, `MEMISLOCKED`, `MEMGETREGIONCOUNT`,
//!   `MEMGETREGIONINFO`, `MEMGETBADBLOCK`, `MEMSETBADBLOCK`,
//!   `ECCGETSTATS`, `MTDFILEMODE`, `BLKRRPART` and the OTP requests
//!   `OTPSELECT`, `OTPGETREGIONCOUNT`, `OTPGETREGIONINFO`, `OTPLOCK`
//!   and `OTPERASE`. Commands that change the flash need a descriptor
//!   opened for writing (`EPERM`). In an OTP mode `read` and `write`
//!   reach the factory or user OTP area instead of the array, and
//!   writing the factory area is `EROFS`. The deprecated layout
//!   requests are `EOPNOTSUPP`; `BLKPG` partition editing is not
//!   offered (`ENOTTY`).
//!
//! Two differences from Linux: `MTDFILEMODE` and `OTPSELECT` do not
//! rewind the descriptor (the position belongs to the VFS here), and the
//! per-request ECC counts of `MEMREAD` are taken from the device's
//! statistics around each call, so a concurrent reader's errors can
//! be counted in.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_block::BlockError;
use narf_filesystem::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};

use crate::{
    otp_op, MtdError, MtdInfo, MtdType, OobMode, OobReadOps, OobWriteOps, MTD_WRITEABLE,
    OTP_INFO_SIZE,
};

/// `MTD_CHAR_MAJOR`.
pub const MTD_CHAR_MAJOR: u32 = 90;

/// `MTD_FILE_MODE_NORMAL`.
pub const MTD_FILE_MODE_NORMAL: u8 = 0;
/// `MTD_FILE_MODE_OTP_FACTORY`.
pub const MTD_FILE_MODE_OTP_FACTORY: u8 = 1;
/// `MTD_FILE_MODE_OTP_USER`.
pub const MTD_FILE_MODE_OTP_USER: u8 = 2;
/// `MTD_OTP_OFF`, `MTD_OTP_FACTORY`, `MTD_OTP_USER`: the `OTPSELECT`
/// argument.
pub const MTD_OTP_OFF: i32 = 0;
/// `MTD_OTP_FACTORY`.
pub const MTD_OTP_FACTORY: i32 = 1;
/// `MTD_OTP_USER`.
pub const MTD_OTP_USER: i32 = 2;

/// The buffer `OTPGETREGIONCOUNT` / `OTPGETREGIONINFO` hand the
/// driver.
const OTP_INFO_BUF: usize = 4096;

/// `MTD_FILE_MODE_RAW`.
pub const MTD_FILE_MODE_RAW: u8 = 3;

const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((b'M' as u32) << 8) | nr
}
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

/// `MEMGETINFO` = `_IOR('M', 1, struct mtd_info_user)`.
pub const MEMGETINFO: u32 = ioc(IOC_READ, 1, 32);
/// `MEMERASE` = `_IOW('M', 2, struct erase_info_user)`.
pub const MEMERASE: u32 = ioc(IOC_WRITE, 2, 8);
/// `MEMWRITEOOB` = `_IOWR('M', 3, struct mtd_oob_buf)`.
pub const MEMWRITEOOB: u32 = ioc(IOC_READ | IOC_WRITE, 3, 16);
/// `MEMREADOOB` = `_IOWR('M', 4, struct mtd_oob_buf)`.
pub const MEMREADOOB: u32 = ioc(IOC_READ | IOC_WRITE, 4, 16);
/// `MEMLOCK` = `_IOW('M', 5, struct erase_info_user)`.
pub const MEMLOCK: u32 = ioc(IOC_WRITE, 5, 8);
/// `MEMUNLOCK` = `_IOW('M', 6, struct erase_info_user)`.
pub const MEMUNLOCK: u32 = ioc(IOC_WRITE, 6, 8);
/// `MEMGETREGIONCOUNT` = `_IOR('M', 7, int)`.
pub const MEMGETREGIONCOUNT: u32 = ioc(IOC_READ, 7, 4);
/// `MEMGETREGIONINFO` = `_IOWR('M', 8, struct region_info_user)`.
pub const MEMGETREGIONINFO: u32 = ioc(IOC_READ | IOC_WRITE, 8, 16);
/// `MEMGETOOBSEL` = `_IOR('M', 10, struct nand_oobinfo)` (legacy).
pub const MEMGETOOBSEL: u32 = ioc(IOC_READ, 10, 200);
/// `MEMGETBADBLOCK` = `_IOW('M', 11, __kernel_loff_t)`.
pub const MEMGETBADBLOCK: u32 = ioc(IOC_WRITE, 11, 8);
/// `MEMSETBADBLOCK` = `_IOW('M', 12, __kernel_loff_t)`.
pub const MEMSETBADBLOCK: u32 = ioc(IOC_WRITE, 12, 8);
/// `OTPSELECT` = `_IOR('M', 13, int)`.
pub const OTPSELECT: u32 = ioc(IOC_READ, 13, 4);
/// `OTPGETREGIONCOUNT` = `_IOW('M', 14, int)`.
pub const OTPGETREGIONCOUNT: u32 = ioc(IOC_WRITE, 14, 4);
/// `OTPGETREGIONINFO` = `_IOW('M', 15, struct otp_info)`.
pub const OTPGETREGIONINFO: u32 = ioc(IOC_WRITE, 15, 12);
/// `OTPLOCK` = `_IOR('M', 16, struct otp_info)`.
pub const OTPLOCK: u32 = ioc(IOC_READ, 16, 12);
/// `ECCGETLAYOUT` = `_IOR('M', 17, struct nand_ecclayout_user)`.
pub const ECCGETLAYOUT: u32 = ioc(IOC_READ, 17, 1148);
/// `ECCGETSTATS` = `_IOR('M', 18, struct mtd_ecc_stats)`.
pub const ECCGETSTATS: u32 = ioc(IOC_READ, 18, 16);
/// `MTDFILEMODE` = `_IO('M', 19)`.
pub const MTDFILEMODE: u32 = ioc(IOC_NONE, 19, 0);
/// `MEMERASE64` = `_IOW('M', 20, struct erase_info_user64)`.
pub const MEMERASE64: u32 = ioc(IOC_WRITE, 20, 16);
/// `MEMWRITEOOB64` = `_IOWR('M', 21, struct mtd_oob_buf64)`.
pub const MEMWRITEOOB64: u32 = ioc(IOC_READ | IOC_WRITE, 21, 16);
/// `MEMREADOOB64` = `_IOWR('M', 22, struct mtd_oob_buf64)`.
pub const MEMREADOOB64: u32 = ioc(IOC_READ | IOC_WRITE, 22, 16);
/// `MEMISLOCKED` = `_IOR('M', 23, struct erase_info_user)`.
pub const MEMISLOCKED: u32 = ioc(IOC_READ, 23, 8);
/// `MEMWRITE` = `_IOWR('M', 24, struct mtd_write_req)`.
pub const MEMWRITE: u32 = ioc(IOC_READ | IOC_WRITE, 24, 48);
/// `OTPERASE` = `_IOW('M', 25, struct otp_info)`.
pub const OTPERASE: u32 = ioc(IOC_WRITE, 25, 12);
/// `MEMREAD` = `_IOWR('M', 26, struct mtd_read_req)`.
pub const MEMREAD: u32 = ioc(IOC_READ | IOC_WRITE, 26, 64);
/// `BLKRRPART` = `_IO(0x12, 95)`.
pub const BLKRRPART: u32 = 0x125f;
/// `BLKPG` = `_IO(0x12, 105)`.
pub const BLKPG: u32 = 0x1269;

/// `MTD_OPS_PLACE_OOB` / `AUTO_OOB` / `RAW` as `mtd_write_req.mode`
/// carries them.
fn oob_mode(raw: u8) -> Result<OobMode, FsError> {
    OobMode::from_raw(raw).ok_or(FsError::InvalidData)
}

/// `mtd_kmalloc_up_to()`'s cap on one transfer's bounce buffer is
/// the erase block; the request loops below use the same bound.
const OOB_IOCTL_MAX: u32 = 4096;

/// `MtdError` as the errno `mtdchar` returns.
pub fn fs_error(e: MtdError) -> FsError {
    match e {
        MtdError::Invalid => FsError::InvalidData,
        MtdError::ReadOnly => FsError::ReadOnly,
        MtdError::NotSupported => FsError::OperationNotSupported,
        MtdError::EccFailed => FsError::BadChecksum,
        MtdError::Io | MtdError::EraseFailed { .. } => FsError::Io(BlockError::IOError),
        MtdError::NoDevice => FsError::NoDevice,
        MtdError::NoSpace => FsError::NoSpace,
        MtdError::Busy => FsError::Busy,
        MtdError::NoData => FsError::NoData,
        MtdError::CrossDevice => FsError::CrossDevice,
        MtdError::OutOfRange => FsError::OutOfRange,
    }
}

/// `EINVAL` / `ENXIO` for `llseek`.
const EINVAL: i64 = 22;
const ENXIO: i64 = 6;

/// `fixed_size_llseek(file, offset, whence, size)`
/// (`generic_file_llseek_size()` + `vfs_setpos()`).
pub fn llseek(size: u64, offset: i64, whence: u32, pos: u64) -> Result<u64, i64> {
    let eof = i64::try_from(size).unwrap_or(i64::MAX);
    let target = match whence {
        0 => offset,
        1 if offset == 0 => return Ok(pos),
        1 => (pos as i64).checked_add(offset).ok_or(EINVAL)?,
        2 => eof.checked_add(offset).ok_or(EINVAL)?,
        // SEEK_DATA: everything is data.
        3 if offset < 0 || offset >= eof => return Err(ENXIO),
        3 => offset,
        // SEEK_HOLE: the only hole is at the end.
        4 if offset < 0 || offset >= eof => return Err(ENXIO),
        4 => eof,
        _ => return Err(EINVAL),
    };
    if target < 0 || target > eof {
        return Err(EINVAL);
    }
    Ok(target as u64)
}

/// `mtdchar_read()` at `pos` in file mode `mode`.
pub fn read_at(mtd: &MtdInfo, mode: u8, pos: u64, buf: &mut [u8]) -> Result<usize, FsError> {
    let size = mtd.size();
    let count = if pos >= size {
        0
    } else {
        (size - pos).min(buf.len() as u64) as usize
    };
    if count == 0 {
        return Ok(0);
    }
    let buf = &mut buf[..count];
    let res = match mode {
        MTD_FILE_MODE_RAW => {
            let mut ops = OobReadOps {
                mode: OobMode::Raw,
                data: Some(buf),
                oob: None,
                ooboffs: 0,
                retlen: 0,
                oobretlen: 0,
            };
            let res = mtd.read_oob(pos, &mut ops);
            res.map(|_| ops.retlen).map_err(|e| (e, ops.retlen))
        }
        MTD_FILE_MODE_NORMAL => mtd.read(pos, buf).map(|_| count).map_err(|e| (e, count)),
        MTD_FILE_MODE_OTP_FACTORY | MTD_FILE_MODE_OTP_USER => return read_otp(mtd, mode, pos, buf),
        _ => return Err(FsError::OperationNotSupported),
    };
    match res {
        Ok(n) => Ok(n),
        // The data came back; the NAND tools want to see it.
        Err((MtdError::EccFailed, n)) => Ok(n),
        Err((e, _)) => Err(fs_error(e)),
    }
}

/// `mtdchar_write()` at `pos` in file mode `mode`.
pub fn write_at(mtd: &MtdInfo, mode: u8, pos: u64, buf: &[u8]) -> Result<usize, FsError> {
    let size = mtd.size();
    if pos >= size {
        return Err(FsError::NoSpace);
    }
    let count = (size - pos).min(buf.len() as u64) as usize;
    if count == 0 {
        return Ok(0);
    }
    let buf = &buf[..count];
    match mode {
        MTD_FILE_MODE_NORMAL => mtd.write(pos, buf).map_err(fs_error),
        MTD_FILE_MODE_RAW => {
            let mut ops = OobWriteOps {
                mode: OobMode::Raw,
                data: Some(buf),
                oob: None,
                ooboffs: 0,
                retlen: 0,
                oobretlen: 0,
            };
            mtd.write_oob(pos, &mut ops).map_err(fs_error)?;
            Ok(ops.retlen)
        }
        MTD_FILE_MODE_OTP_FACTORY => Err(FsError::ReadOnly),
        MTD_FILE_MODE_OTP_USER => write_otp(mtd, pos, buf),
        _ => Err(FsError::OperationNotSupported),
    }
}

/// `mtdchar_read()`'s OTP loop: read until `buf` is full or the area
/// ends (`retlen == 0`). `buf` is already clamped to the device size.
fn read_otp(mtd: &MtdInfo, mode: u8, pos: u64, buf: &mut [u8]) -> Result<usize, FsError> {
    let mut done = 0;
    while done < buf.len() {
        let at = pos + done as u64;
        let res = if mode == MTD_FILE_MODE_OTP_FACTORY {
            mtd.read_fact_prot_reg(at, &mut buf[done..])
        } else {
            mtd.read_user_prot_reg(at, &mut buf[done..])
        };
        match res {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) => return Err(fs_error(e)),
        }
    }
    Ok(done)
}

/// `mtdchar_write()`'s OTP loop: `ENOSPC` only when nothing at all
/// was written.
fn write_otp(mtd: &MtdInfo, pos: u64, buf: &[u8]) -> Result<usize, FsError> {
    let mut done = 0;
    while done < buf.len() {
        match mtd.write_user_prot_reg(pos + done as u64, &buf[done..]) {
            Ok(n) => done += n,
            Err(MtdError::NoSpace) if done != 0 => break,
            Err(e) => return Err(fs_error(e)),
        }
    }
    Ok(done)
}

/// `mtd_has_oob()`: drivers here report OOB through a non-zero OOB
/// size (the `_read_oob`/`_write_oob` hooks are trait defaults).
fn has_oob(mtd: &MtdInfo) -> bool {
    mtd.oobsize() != 0
}

fn rd_u32(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn rd_u64(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_ne_bytes(v)
}

/// `struct mtd_info_user` as `MEMGETINFO` copies it out.
pub fn info_user(mtd: &MtdInfo) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = mtd.mtd_type() as u8;
    out[4..8].copy_from_slice(&mtd.flags().to_ne_bytes());
    // `size` is 32 bits in the old ABI; Linux truncates it the same way.
    out[8..12].copy_from_slice(&(mtd.size() as u32).to_ne_bytes());
    out[12..16].copy_from_slice(&mtd.erasesize().to_ne_bytes());
    out[16..20].copy_from_slice(&mtd.writesize().to_ne_bytes());
    out[20..24].copy_from_slice(&mtd.oobsize().to_ne_bytes());
    out
}

/// `struct mtd_ecc_stats` as `ECCGETSTATS` copies it out.
pub fn ecc_stats_user(mtd: &MtdInfo) -> [u8; 16] {
    let s = mtd.ecc_stats();
    let mut out = [0u8; 16];
    for (i, v) in [s.corrected, s.failed, s.badblocks, s.bbtblocks]
        .into_iter()
        .enumerate()
    {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_ne_bytes());
    }
    out
}

/// One open of `/dev/mtdN` or `/dev/mtdNro` (`struct mtd_file_info`).
#[derive(Debug)]
pub struct MtdFile {
    mtd: Arc<MtdInfo>,
    minor: u32,
    writable: bool,
    mode: AtomicU8,
}

impl Drop for MtdFile {
    /// `mtdchar_close()`: only a descriptor opened for writing syncs.
    fn drop(&mut self) {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        if self.writable {
            self.mtd.sync();
        }
    }
}

/// `mtdchar_open()` for `minor` (device `minor >> 1`, read-only node
/// when the low bit is set).
pub fn open(minor: u32, write: bool) -> Result<TcbArc<MtdFile>, FsError> {
    if write && minor & 1 != 0 {
        return Err(FsError::PermissionDenied);
    }
    let mtd = crate::registry::get(minor >> 1).ok_or(FsError::NoDevice)?;
    if mtd.mtd_type() == MtdType::Absent {
        return Err(FsError::NoDevice);
    }
    if write && mtd.flags() & MTD_WRITEABLE == 0 {
        return Err(FsError::PermissionDenied);
    }
    Ok(TcbArc::new(MtdFile {
        mtd,
        minor,
        writable: write,
        mode: AtomicU8::new(MTD_FILE_MODE_NORMAL),
    }))
}

impl MtdFile {
    /// The device this descriptor reaches.
    pub fn mtd(&self) -> &Arc<MtdInfo> {
        &self.mtd
    }

    /// The current `MTDFILEMODE` mode.
    pub fn mode(&self) -> u8 {
        self.mode.load(Ordering::Relaxed)
    }

    /// `otp_select_filemode()`: a mode whose read hook is missing is
    /// `EOPNOTSUPP` and leaves the descriptor in normal mode.
    fn otp_select_filemode(&self, otp: i32) -> Result<(), FsError> {
        let mode = match otp {
            MTD_OTP_FACTORY => {
                if self.mtd.otp_ops() & otp_op::FACT_READ == 0 {
                    return Err(FsError::OperationNotSupported);
                }
                MTD_FILE_MODE_OTP_FACTORY
            }
            MTD_OTP_USER => {
                if self.mtd.otp_ops() & otp_op::USER_READ == 0 {
                    return Err(FsError::OperationNotSupported);
                }
                MTD_FILE_MODE_OTP_USER
            }
            MTD_OTP_OFF => MTD_FILE_MODE_NORMAL,
            _ => return Err(FsError::InvalidData),
        };
        self.mode.store(mode, Ordering::Relaxed);
        Ok(())
    }

    /// `mtdchar_ioctl()`'s first switch: commands that change the
    /// flash need `FMODE_WRITE`; unknown commands are `ENOTTY`.
    fn check_cmd(&self, cmd: u32) -> Result<(), FsError> {
        match cmd {
            MEMGETREGIONCOUNT | MEMGETREGIONINFO | MEMGETINFO | MEMREADOOB | MEMREADOOB64
            | MEMREAD | MEMISLOCKED | MEMGETOOBSEL | MEMGETBADBLOCK | OTPSELECT
            | OTPGETREGIONCOUNT | OTPGETREGIONINFO | ECCGETLAYOUT | ECCGETSTATS | MTDFILEMODE
            | BLKRRPART => Ok(()),
            MEMERASE | MEMERASE64 | MEMLOCK | MEMUNLOCK | MEMSETBADBLOCK | MEMWRITEOOB
            | MEMWRITEOOB64 | MEMWRITE | OTPLOCK | OTPERASE => {
                if self.writable {
                    Ok(())
                } else {
                    Err(FsError::OperationNotPermitted)
                }
            }
            _ => Err(FsError::Unsupported),
        }
    }

    /// `mtdchar_ioctl()`: the result is the ioctl's return value.
    pub fn ioctl(&self, cmd: u32, arg: u64, user: &dyn IoctlContext) -> Result<u64, FsError> {
        self.check_cmd(cmd)?;
        let mtd = &self.mtd;
        match cmd {
            MEMGETREGIONCOUNT => {
                let n = mtd.erase_regions().len() as u32;
                user.write(arg, &n.to_ne_bytes())?;
                Ok(0)
            }
            MEMGETREGIONINFO => {
                let mut ur = [0u8; 16];
                user.read(arg, &mut ur)?;
                let idx = rd_u32(&ur, 12) as usize;
                let r = mtd.erase_regions().get(idx).ok_or(FsError::InvalidData)?;
                ur[0..4].copy_from_slice(&(r.offset as u32).to_ne_bytes());
                ur[4..8].copy_from_slice(&r.erasesize.to_ne_bytes());
                ur[8..12].copy_from_slice(&r.numblocks.to_ne_bytes());
                user.write(arg, &ur[..12])?;
                Ok(0)
            }
            MEMGETINFO => {
                user.write(arg, &info_user(mtd))?;
                Ok(0)
            }
            MEMERASE | MEMERASE64 => {
                let (addr, len) = if cmd == MEMERASE64 {
                    let mut e = [0u8; 16];
                    user.read(arg, &mut e)?;
                    (rd_u64(&e, 0), rd_u64(&e, 8))
                } else {
                    let mut e = [0u8; 8];
                    user.read(arg, &mut e)?;
                    (rd_u32(&e, 0) as u64, rd_u32(&e, 4) as u64)
                };
                mtd.erase(addr, len).map_err(fs_error)?;
                Ok(0)
            }
            MEMWRITEOOB | MEMWRITEOOB64 => {
                let (start, length, ptr, retp) = self.oob_buf(cmd, arg, user)?;
                self.write_oob(start, length, ptr, retp, user)?;
                Ok(0)
            }
            MEMREADOOB | MEMREADOOB64 => {
                let (start, length, ptr, retp) = self.oob_buf(cmd, arg, user)?;
                self.read_oob(start, length, ptr, retp, user)?;
                Ok(0)
            }
            MEMWRITE => self.write_req(arg, user).map(|()| 0),
            MEMREAD => self.read_req(arg, user),
            MEMLOCK | MEMUNLOCK | MEMISLOCKED => {
                let mut e = [0u8; 8];
                user.read(arg, &mut e)?;
                let (ofs, len) = (rd_u32(&e, 0) as u64, rd_u32(&e, 4) as u64);
                match cmd {
                    MEMLOCK => mtd.lock(ofs, len).map(|()| 0),
                    MEMUNLOCK => mtd.unlock(ofs, len).map(|()| 0),
                    _ => mtd.is_locked(ofs, len).map(u64::from),
                }
                .map_err(fs_error)
            }
            MEMGETBADBLOCK | MEMSETBADBLOCK => {
                let mut o = [0u8; 8];
                user.read(arg, &mut o)?;
                let offs = i64::from_ne_bytes(o);
                let offs = u64::try_from(offs).map_err(|_| FsError::InvalidData)?;
                if cmd == MEMGETBADBLOCK {
                    mtd.block_isbad(offs).map(u64::from).map_err(fs_error)
                } else {
                    mtd.block_markbad(offs).map(|()| 0).map_err(fs_error)
                }
            }
            ECCGETSTATS => {
                user.write(arg, &ecc_stats_user(mtd))?;
                Ok(0)
            }
            MTDFILEMODE => {
                self.mode.store(MTD_FILE_MODE_NORMAL, Ordering::Relaxed);
                match arg {
                    a if a == MTD_FILE_MODE_OTP_FACTORY as u64
                        || a == MTD_FILE_MODE_OTP_USER as u64 =>
                    {
                        self.otp_select_filemode(a as i32).map(|()| 0)
                    }
                    a if a == MTD_FILE_MODE_RAW as u64 => {
                        if !has_oob(mtd) {
                            return Err(FsError::OperationNotSupported);
                        }
                        self.mode.store(MTD_FILE_MODE_RAW, Ordering::Relaxed);
                        Ok(0)
                    }
                    a if a == MTD_FILE_MODE_NORMAL as u64 => Ok(0),
                    _ => Err(FsError::InvalidData),
                }
            }
            // No reread-partitions feature: Linux returns 0 too.
            BLKRRPART => Ok(0),
            OTPSELECT => {
                let mut m = [0u8; 4];
                user.read(arg, &mut m)?;
                self.mode.store(MTD_FILE_MODE_NORMAL, Ordering::Relaxed);
                self.otp_select_filemode(i32::from_ne_bytes(m)).map(|()| 0)
            }
            OTPGETREGIONCOUNT | OTPGETREGIONINFO => {
                let regions = match self.mode() {
                    MTD_FILE_MODE_OTP_FACTORY => mtd.get_fact_prot_info(OTP_INFO_BUF),
                    MTD_FILE_MODE_OTP_USER => mtd.get_user_prot_info(OTP_INFO_BUF),
                    _ => return Err(FsError::InvalidData),
                }
                .map_err(fs_error)?;
                if cmd == OTPGETREGIONCOUNT {
                    user.write(arg, &(regions.len() as i32).to_ne_bytes())?;
                } else {
                    let mut out = Vec::with_capacity(regions.len() * OTP_INFO_SIZE);
                    for r in &regions {
                        out.extend_from_slice(&r.to_user());
                    }
                    user.write(arg, &out)?;
                }
                Ok(0)
            }
            OTPLOCK | OTPERASE => {
                if self.mode() != MTD_FILE_MODE_OTP_USER {
                    return Err(FsError::InvalidData);
                }
                let mut oi = [0u8; OTP_INFO_SIZE];
                user.read(arg, &mut oi)?;
                let (start, length) = (rd_u32(&oi, 0) as u64, rd_u32(&oi, 4) as u64);
                if cmd == OTPLOCK {
                    mtd.lock_user_prot_reg(start, length)
                } else {
                    mtd.erase_user_prot_reg(start, length)
                }
                .map(|()| 0)
                .map_err(fs_error)
            }
            // Layout requests need `mtd->ooblayout`, which no driver
            // provides yet.
            _ => Err(FsError::OperationNotSupported),
        }
    }

    /// `struct mtd_oob_buf` / `mtd_oob_buf64`: `(start, length, ptr,
    /// where to store the returned length)`.
    fn oob_buf(
        &self,
        cmd: u32,
        arg: u64,
        user: &dyn IoctlContext,
    ) -> Result<(u64, u32, u64, u64), FsError> {
        let mut b = [0u8; 16];
        user.read(arg, &mut b)?;
        Ok(match cmd {
            // { u32 start; u32 length; u8 *ptr; }. MEMWRITEOOB stores
            // the length in `length`, MEMREADOOB in `start`.
            MEMWRITEOOB => (rd_u32(&b, 0) as u64, rd_u32(&b, 4), rd_u64(&b, 8), arg + 4),
            MEMREADOOB => (rd_u32(&b, 0) as u64, rd_u32(&b, 4), rd_u64(&b, 8), arg),
            // { u64 start; u32 pad; u32 length; u64 usr_ptr; }.
            _ => {
                let mut b = [0u8; 24];
                user.read(arg, &mut b)?;
                (rd_u64(&b, 0), rd_u32(&b, 12), rd_u64(&b, 16), arg + 12)
            }
        })
    }

    fn oob_args(&self, start: u64, length: u32) -> Result<(u64, u32, OobMode), FsError> {
        let mtd = &self.mtd;
        if length > OOB_IOCTL_MAX {
            return Err(FsError::InvalidData);
        }
        let ws = mtd.writesize().max(1) as u64;
        let ooboffs = (start & (ws - 1)) as u32;
        if ooboffs != 0 && length > mtd.oobsize().saturating_sub(ooboffs) {
            return Err(FsError::InvalidData);
        }
        let mode = if self.mode() == MTD_FILE_MODE_RAW {
            OobMode::Raw
        } else {
            OobMode::Place
        };
        Ok((start & !(ws - 1), ooboffs, mode))
    }

    /// `mtdchar_writeoob()`.
    fn write_oob(
        &self,
        start: u64,
        length: u32,
        ptr: u64,
        retp: u64,
        user: &dyn IoctlContext,
    ) -> Result<(), FsError> {
        if !has_oob(&self.mtd) {
            return Err(FsError::OperationNotSupported);
        }
        let (page, ooboffs, mode) = self.oob_args(start, length)?;
        let mut oob = vec![0u8; length as usize];
        user.read(ptr, &mut oob)?;
        let mut ops = OobWriteOps {
            mode,
            data: None,
            oob: Some(&oob),
            ooboffs,
            retlen: 0,
            oobretlen: 0,
        };
        let res = self.mtd.write_oob(page, &mut ops);
        user.write(retp, &(ops.oobretlen as u32).to_ne_bytes())?;
        res.map_err(fs_error)
    }

    /// `mtdchar_readoob()`.
    fn read_oob(
        &self,
        start: u64,
        length: u32,
        ptr: u64,
        retp: u64,
        user: &dyn IoctlContext,
    ) -> Result<(), FsError> {
        let (page, ooboffs, mode) = self.oob_args(start, length)?;
        let mut oob = vec![0u8; length as usize];
        let mut ops = OobReadOps {
            mode,
            data: None,
            oob: Some(&mut oob),
            ooboffs,
            retlen: 0,
            oobretlen: 0,
        };
        let res = self.mtd.read_oob(page, &mut ops);
        let n = ops.oobretlen;
        user.write(retp, &(n as u32).to_ne_bytes())?;
        if n != 0 {
            user.write(ptr, &oob[..n])?;
        }
        match res {
            Ok(_) | Err(MtdError::EccFailed) => Ok(()),
            Err(e) => Err(fs_error(e)),
        }
    }

    /// `mtdchar_write_ioctl()`: `struct mtd_write_req`.
    fn write_req(&self, arg: u64, user: &dyn IoctlContext) -> Result<(), FsError> {
        let mtd = &self.mtd;
        let mut req = [0u8; 48];
        user.read(arg, &mut req)?;
        let mut start = rd_u64(&req, 0);
        let usr_data = rd_u64(&req, 24);
        let usr_oob = rd_u64(&req, 32);
        let mode = oob_mode(req[40])?;
        if !has_oob(mtd) {
            return Err(FsError::OperationNotSupported);
        }
        let mut len = if usr_data == 0 {
            0
        } else {
            rd_u64(&req, 8) & 0xffff_ffff
        };
        let mut ooblen = if usr_oob == 0 {
            0
        } else {
            rd_u64(&req, 16) & 0xffff_ffff
        };
        match start.checked_add(len) {
            Some(end) if end <= mtd.size() => {}
            _ => return Err(FsError::InvalidData),
        }
        let es = mtd.erasesize().max(1) as u64;
        let (mut data_ptr, mut oob_ptr) = (usr_data, usr_oob);
        let mut datbuf = vec![0u8; len.min(es) as usize];
        let mut oobbuf = vec![0u8; ooblen.min(es) as usize];
        while len > 0 || (usr_data == 0 && ooblen > 0) {
            let mut dlen = len.min(datbuf.len() as u64);
            if dlen == es {
                dlen -= (start + dlen) % mtd.writesize().max(1) as u64;
            }
            let olen = adjust_oob_length(mtd, start, dlen, ooblen.min(oobbuf.len() as u64), mode);
            let d = &mut datbuf[..dlen as usize];
            let o = &mut oobbuf[..olen as usize];
            // copy_from_user() of nothing is a no-op in Linux, so an
            // absent buffer (pointer 0) is never touched.
            if !d.is_empty() {
                user.read(data_ptr, d)?;
            }
            if !o.is_empty() {
                user.read(oob_ptr, o)?;
            }
            let mut ops = OobWriteOps {
                mode,
                data: (dlen > 0).then_some(&d[..]),
                oob: (olen > 0).then_some(&o[..]),
                ooboffs: 0,
                retlen: 0,
                oobretlen: 0,
            };
            mtd.write_oob(start, &mut ops).map_err(fs_error)?;
            if ops.retlen == 0 && ops.oobretlen == 0 {
                // A driver that moved nothing would spin forever.
                return Err(FsError::Io(BlockError::IOError));
            }
            start += ops.retlen as u64;
            len -= ops.retlen as u64;
            data_ptr += ops.retlen as u64;
            ooblen -= ops.oobretlen as u64;
            oob_ptr += ops.oobretlen as u64;
        }
        Ok(())
    }

    /// `mtdchar_read_ioctl()`: `struct mtd_read_req`, with the ECC
    /// statistics and the lengths read written back.
    fn read_req(&self, arg: u64, user: &dyn IoctlContext) -> Result<u64, FsError> {
        let mtd = &self.mtd;
        let mut req = [0u8; 64];
        user.read(arg, &mut req)?;
        let mut start = rd_u64(&req, 0);
        let orig_len = rd_u64(&req, 8);
        let orig_ooblen = rd_u64(&req, 16);
        let usr_data = rd_u64(&req, 24);
        let usr_oob = rd_u64(&req, 32);
        let mode = oob_mode(req[40])?;
        if !has_oob(mtd) {
            return Err(FsError::OperationNotSupported);
        }
        let mut len = if usr_data == 0 {
            0
        } else {
            orig_len & 0xffff_ffff
        };
        let mut ooblen = if usr_oob == 0 {
            0
        } else {
            orig_ooblen & 0xffff_ffff
        };
        let (mut uncorrectable, mut corrected, mut max_bitflips) = (0u32, 0u32, 0u32);
        let mut result: Result<(), FsError> = Ok(());
        match start.checked_add(len) {
            Some(end) if end <= mtd.size() => {}
            _ => result = Err(FsError::InvalidData),
        }
        if result.is_ok() {
            let es = mtd.erasesize().max(1) as u64;
            let (mut data_ptr, mut oob_ptr) = (usr_data, usr_oob);
            let mut datbuf = vec![0u8; len.min(es) as usize];
            let mut oobbuf = vec![0u8; ooblen.min(es) as usize];
            while len > 0 || (usr_data == 0 && ooblen > 0) {
                let mut dlen = len.min(datbuf.len() as u64);
                if dlen == es {
                    dlen -= (start + dlen) % mtd.writesize().max(1) as u64;
                }
                let olen = ooblen.min(oobbuf.len() as u64);
                let before = mtd.ecc_stats();
                let d = &mut datbuf[..dlen as usize];
                let o = &mut oobbuf[..olen as usize];
                let mut ops = OobReadOps {
                    mode,
                    data: (dlen > 0).then_some(d),
                    oob: (olen > 0).then_some(o),
                    ooboffs: 0,
                    retlen: 0,
                    oobretlen: 0,
                };
                let res = mtd.read_oob(start, &mut ops);
                let (retlen, oobretlen) = (ops.retlen, ops.oobretlen);
                let after = mtd.ecc_stats();
                uncorrectable += after.failed.saturating_sub(before.failed);
                corrected += after.corrected.saturating_sub(before.corrected);
                if let Ok(st) = &res {
                    max_bitflips = max_bitflips.max(st.max_bitflips);
                }
                match res {
                    Ok(_) | Err(MtdError::EccFailed) => {}
                    Err(e) => {
                        result = Err(fs_error(e));
                        break;
                    }
                }
                // As above: skip the copy for a buffer that moved nothing.
                let copy_out = |ptr: u64, buf: &[u8]| {
                    if buf.is_empty() {
                        Ok(())
                    } else {
                        user.write(ptr, buf)
                    }
                };
                if let Err(e) = copy_out(data_ptr, &datbuf[..retlen])
                    .and_then(|()| copy_out(oob_ptr, &oobbuf[..oobretlen]))
                {
                    result = Err(e);
                    break;
                }
                if retlen == 0 && oobretlen == 0 {
                    result = Err(FsError::Io(BlockError::IOError));
                    break;
                }
                start += retlen as u64;
                len -= retlen as u64;
                data_ptr += retlen as u64;
                ooblen -= oobretlen as u64;
                oob_ptr += oobretlen as u64;
            }
        }
        // Report every ECC event of the whole request.
        if result.is_ok() {
            if uncorrectable > 0 {
                result = Err(FsError::BadChecksum);
            } else if corrected > 0 {
                result = Err(FsError::Corrupted);
            }
        }
        // `req.len` / `req.ooblen` become the amounts transferred.
        req[8..16].copy_from_slice(&(orig_len - len).to_ne_bytes());
        req[16..24].copy_from_slice(&(orig_ooblen - ooblen).to_ne_bytes());
        req[48..52].copy_from_slice(&uncorrectable.to_ne_bytes());
        req[52..56].copy_from_slice(&corrected.to_ne_bytes());
        req[56..60].copy_from_slice(&max_bitflips.to_ne_bytes());
        user.write(arg, &req[..60])?;
        result.map(|()| 0)
    }
}

/// `adjust_oob_length()`: OOB bytes for the pages a data+OOB write
/// covers.
fn adjust_oob_length(mtd: &MtdInfo, start: u64, len: u64, ooblen: u64, mode: OobMode) -> u64 {
    if len == 0 || ooblen == 0 {
        return ooblen;
    }
    let ws = mtd.writesize().max(1) as u64;
    let pages = (start + len - 1) / ws - start / ws + 1;
    let per_page = if mode == OobMode::Auto {
        mtd.oobavail()
    } else {
        mtd.oobsize()
    } as u64;
    ooblen.min(pages * per_page)
}

fn node_stat() -> Stat {
    Stat {
        size: 0,
        blocks: 0,
        mode: Mode {
            file_type: FileType::Special,
            perms: 0o600,
        },
        mtime_cycles: 0,
    }
}

fn rdev(minor: u32) -> u64 {
    narf_filesystem::devfs::linux_makedev(MTD_CHAR_MAJOR, minor)
}

impl FileOps for MtdFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { read_at(&self.mtd, self.mode(), offset, buf) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async move { write_at(&self.mtd, self.mode(), offset, buf) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn llseek_pos(&self, offset: i64, whence: u32, pos: u64) -> Option<Result<u64, i64>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        Some(llseek(self.mtd.size(), offset, whence, pos))
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        node_stat()
    }

    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        rdev(self.minor)
    }

    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        narf_filesystem::devfs::char_device_inode(rdev(self.minor))
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_1
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move { self.ioctl(cmd, arg, context) })
    }
}

/// The stable devtmpfs inode of `/dev/mtdN` or `/dev/mtdNro`; each
/// `open(2)` gets an [`MtdFile`].
#[derive(Debug)]
struct MtdNode {
    minor: u32,
}

impl FileOps for MtdNode {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::BadFd) })
    }
    fn stat(&self) -> Stat {
        node_stat()
    }
    fn rdev(&self) -> u64 {
        rdev(self.minor)
    }
    fn ino(&self) -> u64 {
        narf_filesystem::devfs::char_device_inode(rdev(self.minor))
    }
    fn open_instance_checked(&self, write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        open(self.minor, write).map(|f| Some(f as TcbArc<dyn FileOps>))
    }
}

/// The minor of node `name` (`mtdN` → `2N`, `mtdNro` → `2N + 1`),
/// whether or not the device exists.
pub fn minor_of(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("mtd")?;
    let (num, ro) = match rest.strip_suffix("ro") {
        Some(n) => (n, true),
        None => (rest, false),
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if num.len() > 1 && num.starts_with('0') {
        return None;
    }
    let n: u32 = num.parse().ok()?;
    if n as usize >= crate::registry::MAX_MTD_DEVICES {
        return None;
    }
    Some(n * 2 + u32::from(ro))
}

fn lookup(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let minor = minor_of(name)?;
    crate::registry::get(minor >> 1)?;
    Some(TcbArc::new(MtdNode { minor }) as TcbArc<dyn FileOps>)
}

fn enumerate() -> Vec<(String, FileType)> {
    let mut out = Vec::new();
    for d in crate::registry::list() {
        let i = d.index();
        out.push((alloc::format!("mtd{i}"), FileType::Special));
        out.push((alloc::format!("mtd{i}ro"), FileType::Special));
    }
    out
}

static REGISTERED: AtomicBool = AtomicBool::new(false);

/// `init_mtdchar()` and the `/proc/mtd` entry: done on the first
/// device registration, since nothing reaches them before one.
pub fn ensure_registered() {
    if REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_filesystem::devfs::register_provider(narf_filesystem::devfs::DeviceProvider {
        name: "mtd",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
    crate::procfs::register();
}
