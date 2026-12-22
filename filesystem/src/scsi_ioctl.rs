// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/scsi/{scsi_ioctl.c,scsi_error.c,sd.c},
// include/scsi/{sg.h,scsi_ioctl.h}, include/uapi/linux/cdrom.h, v6.8.
// Linux kernel credits: see LICENSES.md.

//! `SG_IO` and the other ioctls that send SCSI commands, on the block device
//! of a disk that is a SCSI logical unit ([`narf_block::scsi_device`]).
//! `/dev/sg*` ([`crate::scsi_generic`]) shares them.
//!
//! LINUX-GAPs:
//! - A signal does not end the wait for a command (`blk_execute_rq` waits
//!   uninterruptibly too, but `/dev/sg*` does not).
//! - No `HDIO_*` ioctls of libata (`ata_sas_scsi_ioctl`): their users fall
//!   back on `SG_IO`.
//! - No 32-bit structures (`CONFIG_COMPAT`).

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_block::scsi::{self, STATUS_CHECK_CONDITION};
use narf_block::scsi_device::{
    self, host_status, Refusal, ResetScope, ScsiData, ScsiDevice, ScsiResult, DEFAULT_SG_TIMEOUT_MS,
};
use narf_lib::errno::{EACCES, EFAULT, EINVAL, EIO, EMSGSIZE, ENOMEM, ENOTTY, ENXIO, EPERM, EROFS};

use crate::IoctlContext;

/// What an ioctl returns: a value, or an errno.
pub(crate) type Answer = Result<u64, i64>;

pub const SG_SET_TIMEOUT: u32 = 0x2201;
pub const SG_GET_TIMEOUT: u32 = 0x2202;
pub const SG_EMULATED_HOST: u32 = 0x2203;
pub const SG_GET_RESERVED_SIZE: u32 = 0x2272;
pub const SG_SET_RESERVED_SIZE: u32 = 0x2275;
pub const SG_GET_VERSION_NUM: u32 = 0x2282;
pub const SG_SCSI_RESET: u32 = 0x2284;
pub const SG_IO: u32 = 0x2285;
pub const SCSI_IOCTL_SEND_COMMAND: u32 = 1;
pub const SCSI_IOCTL_TEST_UNIT_READY: u32 = 2;
pub const SCSI_IOCTL_START_UNIT: u32 = 5;
pub const SCSI_IOCTL_STOP_UNIT: u32 = 6;
pub const CDROMEJECT: u32 = 0x5309;
pub const CDROMCLOSETRAY: u32 = 0x5319;
pub const SCSI_IOCTL_DOORLOCK: u32 = 0x5380;
pub const SCSI_IOCTL_DOORUNLOCK: u32 = 0x5381;
pub const SCSI_IOCTL_GET_IDLUN: u32 = 0x5382;
pub const SCSI_IOCTL_PROBE_HOST: u32 = 0x5385;
pub const SCSI_IOCTL_GET_BUS_NUMBER: u32 = 0x5386;
pub const SCSI_IOCTL_GET_PCI: u32 = 0x5387;
pub const CDROM_SEND_PACKET: u32 = 0x5393;

/// `sg_get_version`: 3.5.27.
const SG_VERSION: i32 = 30527;
/// `BLK_MIN_SG_TIMEOUT`.
const MIN_SG_TIMEOUT_MS: u32 = 7_000;
/// `IOCTL_NORMAL_TIMEOUT`, `START_STOP_TIMEOUT`, `NORMAL_RETRIES`.
const NORMAL_TIMEOUT_MS: u32 = 10_000;
const START_STOP_TIMEOUT_MS: u32 = 60_000;
const NORMAL_RETRIES: u32 = 5;

const CAP_SYS_RAWIO: u32 = 17;
const CAP_SYS_ADMIN: u32 = 21;

/// `struct sg_io_hdr`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SgIoHdr {
    pub interface_id: i32,
    pub dxfer_direction: i32,
    pub cmd_len: u8,
    pub mx_sb_len: u8,
    pub iovec_count: u16,
    pub dxfer_len: u32,
    pub dxferp: u64,
    pub cmdp: u64,
    pub sbp: u64,
    pub timeout: u32,
    pub flags: u32,
    pub pack_id: i32,
    pub usr_ptr: u64,
    pub status: u8,
    pub masked_status: u8,
    pub msg_status: u8,
    pub sb_len_wr: u8,
    pub host_status: u16,
    pub driver_status: u16,
    pub resid: i32,
    pub duration: u32,
    pub info: u32,
}

/// `sizeof(struct sg_io_hdr)`.
pub const SG_IO_HDR_LEN: usize = 88;
/// `interface_id` of the header.
pub const INTERFACE_ID: i32 = b'S' as i32;
pub const SG_DXFER_NONE: i32 = -1;
pub const SG_DXFER_TO_DEV: i32 = -2;
pub const SG_DXFER_FROM_DEV: i32 = -3;
pub const SG_DXFER_TO_FROM_DEV: i32 = -4;
pub const SG_DXFER_UNKNOWN: i32 = -5;
/// `info`: look at the status fields.
pub const SG_INFO_CHECK: u32 = 1;
/// `driver_status`: there are sense data.
pub const DRIVER_SENSE: u16 = 8;

fn bytes_at<const N: usize>(from: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&from[at..at + N]);
    out
}

impl SgIoHdr {
    pub fn parse(b: &[u8; SG_IO_HDR_LEN]) -> Self {
        let int = |at| i32::from_ne_bytes(bytes_at(b, at));
        let unsigned = |at| u32::from_ne_bytes(bytes_at(b, at));
        let short = |at| u16::from_ne_bytes(bytes_at(b, at));
        let pointer = |at| u64::from_ne_bytes(bytes_at(b, at));
        Self {
            interface_id: int(0),
            dxfer_direction: int(4),
            cmd_len: b[8],
            mx_sb_len: b[9],
            iovec_count: short(10),
            dxfer_len: unsigned(12),
            dxferp: pointer(16),
            cmdp: pointer(24),
            sbp: pointer(32),
            timeout: unsigned(40),
            flags: unsigned(44),
            pack_id: int(48),
            usr_ptr: pointer(56),
            status: b[64],
            masked_status: b[65],
            msg_status: b[66],
            sb_len_wr: b[67],
            host_status: short(68),
            driver_status: short(70),
            resid: int(72),
            duration: unsigned(76),
            info: unsigned(80),
        }
    }

    pub fn to_bytes(&self) -> [u8; SG_IO_HDR_LEN] {
        let mut b = [0u8; SG_IO_HDR_LEN];
        b[0..4].copy_from_slice(&self.interface_id.to_ne_bytes());
        b[4..8].copy_from_slice(&self.dxfer_direction.to_ne_bytes());
        b[8] = self.cmd_len;
        b[9] = self.mx_sb_len;
        b[10..12].copy_from_slice(&self.iovec_count.to_ne_bytes());
        b[12..16].copy_from_slice(&self.dxfer_len.to_ne_bytes());
        b[16..24].copy_from_slice(&self.dxferp.to_ne_bytes());
        b[24..32].copy_from_slice(&self.cmdp.to_ne_bytes());
        b[32..40].copy_from_slice(&self.sbp.to_ne_bytes());
        b[40..44].copy_from_slice(&self.timeout.to_ne_bytes());
        b[44..48].copy_from_slice(&self.flags.to_ne_bytes());
        b[48..52].copy_from_slice(&self.pack_id.to_ne_bytes());
        b[56..64].copy_from_slice(&self.usr_ptr.to_ne_bytes());
        b[64] = self.status;
        b[65] = self.masked_status;
        b[66] = self.msg_status;
        b[67] = self.sb_len_wr;
        b[68..70].copy_from_slice(&self.host_status.to_ne_bytes());
        b[70..72].copy_from_slice(&self.driver_status.to_ne_bytes());
        b[72..76].copy_from_slice(&self.resid.to_ne_bytes());
        b[76..80].copy_from_slice(&self.duration.to_ne_bytes());
        b[80..84].copy_from_slice(&self.info.to_ne_bytes());
        b
    }

    /// `get_sg_io_hdr`.
    pub(crate) fn read(ctx: &dyn IoctlContext, at: u64) -> Result<Self, i64> {
        let mut raw = [0u8; SG_IO_HDR_LEN];
        ctx.read(at, &mut raw).map_err(|_| EFAULT)?;
        Ok(Self::parse(&raw))
    }

    /// `put_sg_io_hdr`.
    pub(crate) fn write(&self, ctx: &dyn IoctlContext, at: u64) -> Result<(), i64> {
        ctx.write(at, &self.to_bytes()).map_err(|_| EFAULT)
    }
}

/// `sg_status_byte`.
pub(crate) fn masked_status(status: u8) -> u8 {
    (status >> 1) & 0x7f
}

/// `scsi_status_is_check_condition`.
fn is_check_condition(status: u8) -> bool {
    // And COMMAND TERMINATED.
    matches!(status & 0xfe, STATUS_CHECK_CONDITION | 0x22)
}

/// Where in the caller's memory a command's data are: address and length of
/// each piece.
pub(crate) struct UserPieces(Vec<(u64, usize)>);

impl UserPieces {
    /// One piece, or with `iovec_count` those of a `struct sg_iovec` array at
    /// `at`; of `len` bytes in all (`blk_rq_map_user_io`).
    pub(crate) fn new(
        ctx: &dyn IoctlContext,
        at: u64,
        len: usize,
        iovec_count: u16,
    ) -> Result<Self, i64> {
        /// `UIO_MAXIOV`.
        const MAX_PIECES: usize = 1024;
        let count = usize::from(iovec_count);
        if count > MAX_PIECES {
            return Err(EINVAL);
        }
        let mut pieces = Vec::new();
        pieces.try_reserve_exact(count.max(1)).map_err(|_| ENOMEM)?;
        if count == 0 {
            pieces.push((at, len));
            return Ok(Self(pieces));
        }
        let mut left = len;
        for i in 0..count as u64 {
            let mut raw = [0u8; 16];
            let from = at.checked_add(i * 16).ok_or(EFAULT)?;
            ctx.read(from, &mut raw).map_err(|_| EFAULT)?;
            let base = u64::from_ne_bytes(bytes_at(&raw, 0));
            let size = u64::from_ne_bytes(bytes_at(&raw, 8));
            if size > i64::MAX as u64 {
                return Err(EINVAL);
            }
            // "The shorter of the two wins."
            let take = left.min(usize::try_from(size).unwrap_or(usize::MAX));
            if take != 0 {
                pieces.push((base, take));
                left -= take;
            }
        }
        if pieces.is_empty() {
            return Err(EINVAL);
        }
        Ok(Self(pieces))
    }

    /// What the caller has there now. Data from the device are put over it,
    /// so that where none come the caller's memory stays as it is.
    pub(crate) fn load(&self, ctx: &dyn IoctlContext) -> Result<Vec<u8>, i64> {
        let mut data = zeroed(self.0.iter().map(|p| p.1).sum())?;
        let mut done = 0;
        for &(at, len) in &self.0 {
            ctx.read(at, &mut data[done..done + len])
                .map_err(|_| EFAULT)?;
            done += len;
        }
        Ok(data)
    }

    pub(crate) fn store(&self, ctx: &dyn IoctlContext, data: &[u8]) -> Result<(), i64> {
        let mut done = 0;
        for &(at, len) in &self.0 {
            ctx.write(at, &data[done..done + len]).map_err(|_| EFAULT)?;
            done += len;
        }
        Ok(())
    }
}

pub(crate) fn zeroed(len: usize) -> Result<Vec<u8>, i64> {
    let mut data = Vec::new();
    data.try_reserve_exact(len).map_err(|_| ENOMEM)?;
    data.resize(len, 0);
    Ok(data)
}

fn get_int(ctx: &dyn IoctlContext, at: u64) -> Result<i32, i64> {
    let mut raw = [0u8; 4];
    ctx.read(at, &mut raw).map_err(|_| EFAULT)?;
    Ok(i32::from_ne_bytes(raw))
}

fn put_int(ctx: &dyn IoctlContext, at: u64, value: i32) -> Answer {
    ctx.write(at, &value.to_ne_bytes()).map_err(|_| EFAULT)?;
    Ok(0)
}

pub(crate) fn refused(why: Refusal) -> i64 {
    match why {
        Refusal::NotAllowed => EPERM,
        Refusal::Protected => EROFS,
    }
}

/// `sg_io` of scsi_ioctl.c.
fn sg_io(
    device: &ScsiDevice,
    hdr: &mut SgIoHdr,
    open_for_write: bool,
    ctx: &dyn IoctlContext,
) -> Result<(), i64> {
    if hdr.interface_id != INTERFACE_ID {
        return Err(EINVAL);
    }
    if hdr.dxfer_len > device.max_transfer() {
        return Err(EIO);
    }
    let to_device = match hdr.dxfer_direction {
        _ if hdr.dxfer_len == 0 => false,
        SG_DXFER_TO_DEV => true,
        SG_DXFER_FROM_DEV | SG_DXFER_TO_FROM_DEV => false,
        _ => return Err(EINVAL),
    };
    let mut cdb = [0u8; scsi_device::MAX_CDB];
    let cmd_len = usize::from(hdr.cmd_len);
    if cmd_len > cdb.len() {
        return Err(EINVAL);
    }
    if cmd_len < 6 {
        return Err(EMSGSIZE);
    }
    let cdb = &mut cdb[..cmd_len];
    ctx.read(hdr.cmdp, cdb).map_err(|_| EFAULT)?;
    device
        .check_command(cdb, ctx.capable(CAP_SYS_RAWIO), open_for_write)
        .map_err(refused)?;

    let timeout = match (hdr.timeout, device.sg_timeout.load(Ordering::Relaxed)) {
        (0, 0) => DEFAULT_SG_TIMEOUT_MS,
        (0, of_device) => of_device,
        (of_command, _) => of_command,
    };
    let pieces = if hdr.dxfer_len == 0 {
        None
    } else {
        let len = hdr.dxfer_len as usize;
        Some(UserPieces::new(ctx, hdr.dxferp, len, hdr.iovec_count)?)
    };
    let mut data = match &pieces {
        Some(pieces) => pieces.load(ctx)?,
        None => Vec::new(),
    };
    let start = narf_time::monotonic_ns();
    let result = device.execute(
        cdb,
        match to_device {
            _ if data.is_empty() => ScsiData::None,
            true => ScsiData::Out(&data),
            false => ScsiData::In(&mut data),
        },
        timeout.max(MIN_SG_TIMEOUT_MS),
    );
    hdr.duration = ((narf_time::monotonic_ns() - start) / 1_000_000) as u32;

    // `scsi_complete_sghdr_rq`.
    hdr.status = result.status;
    hdr.masked_status = masked_status(result.status);
    hdr.msg_status = 0;
    hdr.host_status = result.host.into();
    hdr.driver_status = if is_check_condition(result.status) {
        DRIVER_SENSE
    } else {
        0
    };
    hdr.info = 0;
    if hdr.masked_status != 0 || hdr.host_status != 0 || hdr.driver_status != 0 {
        hdr.info |= SG_INFO_CHECK;
    }
    hdr.resid = result.resid as i32;
    hdr.sb_len_wr = 0;
    let mut answer = Ok(());
    if result.sense_len != 0 && hdr.sbp != 0 {
        let len = result.sense_len.min(hdr.mx_sb_len);
        match ctx.write(hdr.sbp, &result.sense[..usize::from(len)]) {
            Ok(()) => hdr.sb_len_wr = len,
            Err(_) => answer = Err(EFAULT),
        }
    }
    if let (Some(pieces), false) = (&pieces, to_device) {
        answer = answer.and(pieces.store(ctx, &data));
    }
    answer
}

/// `scsi_ioctl_sg_io`.
fn sg_io_ioctl(device: &ScsiDevice, arg: u64, writable: bool, ctx: &dyn IoctlContext) -> Answer {
    let mut hdr = SgIoHdr::read(ctx, arg)?;
    let answer = sg_io(device, &mut hdr, writable, ctx);
    if answer != Err(EFAULT) {
        hdr.write(ctx, arg)?;
    }
    answer.map(|()| 0)
}

/// `scsi_cdrom_send_packet`: `struct cdrom_generic_command`.
fn send_packet(device: &ScsiDevice, arg: u64, writable: bool, ctx: &dyn IoctlContext) -> Answer {
    const LEN: usize = 64;
    const BUFLEN: usize = 24;
    const STAT: usize = 28;
    /// `sizeof(struct request_sense)`.
    const SENSE_LEN: u8 = 64;
    let mut cgc = [0u8; LEN];
    ctx.read(arg, &mut cgc).map_err(|_| EFAULT)?;
    // In ticks of `USER_HZ`.
    let timeout = i32::from_ne_bytes(bytes_at(&cgc, 48));
    let sbp = u64::from_ne_bytes(bytes_at(&cgc, 32));
    let mut hdr = SgIoHdr {
        interface_id: INTERFACE_ID,
        dxfer_direction: match cgc[40] {
            0 => SG_DXFER_UNKNOWN,
            1 => SG_DXFER_TO_DEV,
            2 => SG_DXFER_FROM_DEV,
            3 => SG_DXFER_NONE,
            _ => return Err(EINVAL),
        },
        // `cmd` is the first field.
        cmdp: arg,
        cmd_len: 12,
        dxfer_len: u32::from_ne_bytes(bytes_at(&cgc, BUFLEN)),
        dxferp: u64::from_ne_bytes(bytes_at(&cgc, 16)),
        sbp,
        mx_sb_len: if sbp != 0 { SENSE_LEN } else { 0 },
        timeout: u32::try_from(timeout).unwrap_or(0).saturating_mul(10),
        ..Default::default()
    };
    let answer = sg_io(device, &mut hdr, writable, ctx);
    if answer == Err(EFAULT) {
        return Err(EFAULT);
    }
    if hdr.status != 0 {
        return Err(EIO);
    }
    let stat = answer.map_or_else(|errno| -errno as i32, |()| 0);
    cgc[STAT..STAT + 4].copy_from_slice(&stat.to_ne_bytes());
    cgc[BUFLEN..BUFLEN + 4].copy_from_slice(&hdr.resid.to_ne_bytes());
    ctx.write(arg, &cgc).map_err(|_| EFAULT)?;
    answer.map(|()| 0)
}

/// Send a command of the kernel's own, up to `retries` times more where
/// another attempt may do better (`scsi_decide_disposition`).
fn execute_retrying(
    device: &ScsiDevice,
    cdb: &[u8],
    data: &mut [u8],
    to_device: bool,
    timeout_ms: u32,
    retries: u32,
) -> ScsiResult {
    let mut attempt = 0;
    loop {
        let result = device.execute(
            cdb,
            match to_device {
                _ if data.is_empty() => ScsiData::None,
                true => ScsiData::Out(data),
                false => ScsiData::In(data),
            },
            timeout_ms,
        );
        attempt += 1;
        let again = match result.host {
            host_status::DID_OK => match result.sense_header() {
                _ if matches!(
                    result.status,
                    scsi::STATUS_BUSY | scsi::STATUS_TASK_SET_FULL
                ) =>
                {
                    true
                }
                // ABORTED COMMAND, and NOT READY that is becoming ready.
                Some(sense) => sense.key == 0xb || (sense.key, sense.asc, sense.ascq) == (2, 4, 1),
                None => false,
            },
            host_status::DID_BUS_BUSY
            | host_status::DID_PARITY
            | host_status::DID_SOFT_ERROR
            | host_status::DID_TRANSPORT_DISRUPTED => true,
            _ => false,
        };
        if !again || attempt > retries {
            return result;
        }
    }
}

/// `scmd->result`, which some of the ioctls return.
fn result_word(result: &ScsiResult) -> u64 {
    u64::from(result.status) | u64::from(result.host) << 16
}

/// `ioctl_internal_command`.
fn internal_command(device: &ScsiDevice, cdb: [u8; 6], timeout_ms: u32) -> Answer {
    let result = execute_retrying(device, &cdb, &mut [], false, timeout_ms, NORMAL_RETRIES);
    if let Some(sense) = result.sense_header() {
        match sense.key {
            // PREVENT ALLOW MEDIUM REMOVAL is not to be had.
            0x5 if cdb[0] == 0x1e => device.lockable.store(false, Ordering::Relaxed),
            // UNIT ATTENTION: another medium, which is no error.
            0x6 if device.info().removable => return Ok(0),
            _ => {}
        }
    }
    Ok(result_word(&result))
}

fn start_stop(device: &ScsiDevice, how: u8) -> Answer {
    internal_command(device, [0x1b, 0, 0, 0, how, 0], START_STOP_TIMEOUT_MS)
}

/// `scsi_set_medium_removal`.
fn set_medium_removal(device: &ScsiDevice, prevent: bool) -> Answer {
    if !device.info().removable || !device.lockable.load(Ordering::Relaxed) {
        return Ok(0);
    }
    let answer = internal_command(
        device,
        [0x1e, 0, 0, 0, prevent.into(), 0],
        NORMAL_TIMEOUT_MS,
    )?;
    if answer == 0 {
        device.locked.store(prevent, Ordering::Relaxed);
    }
    Ok(answer)
}

/// `scsi_test_unit_ready`.
fn test_unit_ready(device: &ScsiDevice) -> Answer {
    let mut attempts = NORMAL_RETRIES;
    loop {
        let result = execute_retrying(device, &[0; 6], &mut [], false, NORMAL_TIMEOUT_MS, 1);
        attempts -= 1;
        let attention = result
            .sense_header()
            .is_some_and(|s| s.key == scsi::SENSE_KEY_UNIT_ATTENTION);
        if result.is_good() || !attention || attempts == 0 {
            return Ok(result_word(&result));
        }
    }
}

/// `sg_scsi_ioctl`: `struct scsi_ioctl_command`, the lengths of the data to
/// and from the device, then the command and the data.
fn send_command(device: &ScsiDevice, arg: u64, writable: bool, ctx: &dyn IoctlContext) -> Answer {
    const PAGE: u32 = 4096;
    const DATA: u64 = 8;
    if arg == 0 {
        return Err(EINVAL);
    }
    let to_device = get_int(ctx, arg)? as u32;
    let from_device = get_int(ctx, arg.checked_add(4).ok_or(EFAULT)?)? as u32;
    if to_device > PAGE || from_device > PAGE {
        return Err(EINVAL);
    }
    let at = arg.checked_add(DATA).ok_or(EFAULT)?;
    let mut opcode = [0u8; 1];
    ctx.read(at, &mut opcode).map_err(|_| EFAULT)?;
    let mut data = zeroed(to_device.max(from_device) as usize)?;
    let mut cdb = [0u8; 16];
    let cdb = &mut cdb[..scsi_device::command_size(opcode[0])];
    ctx.read(at, cdb).map_err(|_| EFAULT)?;
    if to_device != 0 {
        let from = at.checked_add(cdb.len() as u64).ok_or(EFAULT)?;
        ctx.read(from, &mut data[..to_device as usize])
            .map_err(|_| EFAULT)?;
    }
    device
        .check_command(cdb, ctx.capable(CAP_SYS_RAWIO), writable)
        .map_err(refused)?;
    let (timeout_ms, retries) = match opcode[0] {
        // SEND DIAGNOSTIC, FORMAT UNIT.
        0x1d | 0x04 => (2 * 60 * 60 * 1_000, 1),
        0x1b => (START_STOP_TIMEOUT_MS, NORMAL_RETRIES),
        // MOVE MEDIUM, READ ELEMENT STATUS.
        0xa5 | 0xb8 => (5 * 60 * 1_000, NORMAL_RETRIES),
        // READ DEFECT DATA.
        0x37 => (60_000, 1),
        _ => (DEFAULT_SG_TIMEOUT_MS, NORMAL_RETRIES),
    };
    let result = execute_retrying(device, cdb, &mut data, to_device != 0, timeout_ms, retries);
    if result.status != 0 {
        let len = usize::from(result.sense_len.min(16));
        ctx.write(at, &result.sense[..len]).map_err(|_| EFAULT)?;
    } else {
        ctx.write(at, &data[..from_device as usize])
            .map_err(|_| EFAULT)?;
    }
    Ok(result.status.into())
}

/// `scsi_ioctl_reset`.
fn scsi_reset(device: &ScsiDevice, arg: u64, ctx: &dyn IoctlContext) -> Answer {
    const NO_ESCALATE: i32 = 0x100;
    if !ctx.capable(CAP_SYS_ADMIN) || !ctx.capable(CAP_SYS_RAWIO) {
        return Err(EACCES);
    }
    let how = get_int(ctx, arg)?;
    let wider = [
        ResetScope::Device,
        ResetScope::Target,
        ResetScope::Bus,
        ResetScope::Host,
    ];
    let first = match how & !NO_ESCALATE {
        0 => return Ok(0),
        1 => 0,
        4 => 1,
        2 => 2,
        3 => 3,
        _ => return Err(EIO),
    };
    let last = if how & NO_ESCALATE != 0 { first } else { 3 };
    if wider[first..=last].iter().any(|scope| device.reset(*scope)) {
        Ok(0)
    } else {
        Err(EIO)
    }
}

/// Whether [`scsi_ioctl`] knows `cmd`.
pub(crate) fn is_scsi_ioctl(cmd: u32) -> bool {
    matches!(
        cmd,
        SG_GET_VERSION_NUM
            | SG_SET_TIMEOUT
            | SG_GET_TIMEOUT
            | SG_GET_RESERVED_SIZE
            | SG_SET_RESERVED_SIZE
            | SG_EMULATED_HOST
            | SG_IO
            | SG_SCSI_RESET
            | SCSI_IOCTL_SEND_COMMAND
            | SCSI_IOCTL_TEST_UNIT_READY
            | SCSI_IOCTL_START_UNIT
            | SCSI_IOCTL_STOP_UNIT
            | CDROM_SEND_PACKET
            | CDROMCLOSETRAY
            | CDROMEJECT
            | SCSI_IOCTL_GET_IDLUN
            | SCSI_IOCTL_GET_BUS_NUMBER
            | SCSI_IOCTL_PROBE_HOST
            | SCSI_IOCTL_DOORLOCK
            | SCSI_IOCTL_DOORUNLOCK
            | SCSI_IOCTL_GET_PCI
    )
}

/// `scsi_ioctl`, for a file open for writing if `writable`.
pub(crate) fn scsi_ioctl(
    device: &ScsiDevice,
    cmd: u32,
    arg: u64,
    writable: bool,
    ctx: &dyn IoctlContext,
) -> Answer {
    let info = device.info();
    let max_transfer = device.max_transfer();
    match cmd {
        SG_GET_VERSION_NUM => put_int(ctx, arg, SG_VERSION),
        SG_SET_TIMEOUT => {
            let ticks = u32::try_from(get_int(ctx, arg)?).map_err(|_| EIO)?;
            device
                .sg_timeout
                .store(ticks.saturating_mul(10), Ordering::Relaxed);
            Ok(0)
        }
        SG_GET_TIMEOUT => Ok(u64::from(device.sg_timeout.load(Ordering::Relaxed) / 10)),
        SG_GET_RESERVED_SIZE => {
            let size = device.sg_reserved_size.load(Ordering::Relaxed);
            put_int(ctx, arg, size.min(max_transfer) as i32)
        }
        SG_SET_RESERVED_SIZE => {
            let size = u32::try_from(get_int(ctx, arg)?).map_err(|_| EINVAL)?;
            device
                .sg_reserved_size
                .store(size.min(max_transfer), Ordering::Relaxed);
            Ok(0)
        }
        SG_EMULATED_HOST => put_int(ctx, arg, 1),
        SG_IO => sg_io_ioctl(device, arg, writable, ctx),
        SCSI_IOCTL_SEND_COMMAND => send_command(device, arg, writable, ctx),
        CDROM_SEND_PACKET => send_packet(device, arg, writable, ctx),
        CDROMCLOSETRAY => start_stop(device, 3),
        CDROMEJECT => start_stop(device, 2),
        SCSI_IOCTL_START_UNIT => start_stop(device, 1),
        SCSI_IOCTL_STOP_UNIT => start_stop(device, 0),
        SCSI_IOCTL_TEST_UNIT_READY => test_unit_ready(device),
        SCSI_IOCTL_DOORLOCK => set_medium_removal(device, true),
        SCSI_IOCTL_DOORUNLOCK => set_medium_removal(device, false),
        SCSI_IOCTL_GET_IDLUN => {
            // `struct scsi_idlun`.
            let id = (info.id & 0xff)
                | ((info.lun as u32 & 0xff) << 8)
                | ((info.channel & 0xff) << 16)
                | ((info.host_no & 0xff) << 24);
            let mut out = [0u8; 8];
            out[..4].copy_from_slice(&id.to_ne_bytes());
            out[4..].copy_from_slice(&info.unique_id.to_ne_bytes());
            ctx.write(arg, &out).map_err(|_| EFAULT)?;
            Ok(0)
        }
        SCSI_IOCTL_GET_BUS_NUMBER => put_int(ctx, arg, info.host_no as i32),
        SCSI_IOCTL_PROBE_HOST => {
            // `ioctl_probe`: how much of the name the caller takes, and there
            // the name.
            if arg != 0 {
                let room = get_int(ctx, arg)? as u32 as usize;
                let name = info.host_name.as_bytes();
                let mut out = Vec::with_capacity(name.len() + 1);
                out.extend_from_slice(name);
                out.push(0);
                ctx.write(arg, &out[..room.min(out.len())])
                    .map_err(|_| EFAULT)?;
            }
            Ok(1)
        }
        SCSI_IOCTL_GET_PCI => {
            if info.bus_name.is_empty() {
                return Err(ENXIO);
            }
            let name = info.bus_name.as_bytes();
            ctx.write(arg, &name[..name.len().min(20)])
                .map_err(|_| EFAULT)?;
            Ok(0)
        }
        SG_SCSI_RESET => scsi_reset(device, arg, ctx),
        _ => Err(EINVAL),
    }
}

/// `sd_ioctl`: an ioctl on the block device `name`. `None` if it is not one
/// of these, or not for a SCSI disk.
pub(crate) fn block_ioctl(
    name: &str,
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
) -> Option<Answer> {
    if !is_scsi_ioctl(cmd) {
        return None;
    }
    let parent = narf_block::block_devices()
        .into_iter()
        .find(|d| d.name == name)?
        .parent;
    let device = scsi_device::of_disk(parent.unwrap_or(name))?;
    if parent.is_some() && !ctx.capable(CAP_SYS_RAWIO) {
        // It would reach past the partition.
        return Some(Err(ENOTTY));
    }
    Some(scsi_ioctl(&device, cmd, arg, ctx.writable(), ctx))
}
