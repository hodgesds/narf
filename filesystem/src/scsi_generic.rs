// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/scsi/sg.c, include/scsi/sg.h, v6.8.
// Linux kernel credits: see LICENSES.md.

//! `/dev/sg<N>`, the SCSI generic driver: a character device for each SCSI
//! logical unit ([`narf_block::scsi_device`]), a disk or not.
//!
//! ```text
//! /sys/devices/<parent>/host<H>/target<H>:<C>:<T>/<H>:<C>:<T>:<L>/
//!     generic -> scsi_generic/sg<N>
//!     scsi_generic/sg<N>/     dev uevent subsystem device
//! /sys/class/scsi_generic/sg<N>, /sys/dev/char/21:<N> -> it
//! ```
//!
//! A command is sent with `write(2)` and its answer fetched with `read(2)`,
//! up to [`SG_MAX_QUEUE`] at a time in each open file, or both at once with
//! `SG_IO`. A command that was written runs in a task, one at a time for each
//! device. Its data go to or from the caller's memory in the `write` and
//! the `read`, never while it runs.
//!
//! LINUX-GAPs:
//! - `SG_IO` cannot be interrupted, so no request is ever an orphan
//!   (`SG_SET_KEEP_ORPHAN` is remembered only).
//! - No `mmap(2)` of the reserved buffer; `SG_FLAG_MMAP_IO` is `EINVAL`.
//!   `SG_FLAG_DIRECT_IO` has no effect, as with Linux's `allow_dio=0`.
//! - No `fasync` (`SIGPOLL`), no `BLKTRACE*` ioctls, no `/proc/scsi/sg`.
//! - `readv(2)` and `writev(2)` are `EINVAL`.
//! - An `open(2)` that waits for `O_EXCL` when the device goes gives `ENOENT`,
//!   as it looks the path up again, not `ENODEV`.
//! - A command is polled for. It gives way to other tasks meanwhile, but the
//!   CPU is not idle while a drive spins up.
//! - An answer in the old format does not also overwrite the data that were
//!   written, when a command had both.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;

use narf_block::scsi_device::{self, host_status, Change, ScsiData, ScsiDevice, ScsiResult};
use narf_lib::errno::{
    EAGAIN, EBUSY, EDOM, EFAULT, EINVAL, EIO, EMSGSIZE, ENODEV, ENOMEM, ENOSYS, EPERM,
};
use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;

use crate::scsi_ioctl::{
    masked_status, refused, scsi_ioctl, zeroed, Answer, SgIoHdr, UserPieces, DRIVER_SENSE,
    INTERFACE_ID, SCSI_IOCTL_GET_BUS_NUMBER, SCSI_IOCTL_GET_IDLUN, SCSI_IOCTL_PROBE_HOST,
    SCSI_IOCTL_SEND_COMMAND, SG_DXFER_FROM_DEV, SG_DXFER_NONE, SG_DXFER_TO_DEV,
    SG_DXFER_TO_FROM_DEV, SG_EMULATED_HOST, SG_GET_RESERVED_SIZE, SG_GET_TIMEOUT,
    SG_GET_VERSION_NUM, SG_INFO_CHECK, SG_IO, SG_IO_HDR_LEN, SG_SCSI_RESET, SG_SET_RESERVED_SIZE,
    SG_SET_TIMEOUT,
};
use crate::sysfs::{
    block_host, class_register, get_or_create_child, get_root, kobject_add_attr,
    kobject_add_uevent_attr, kobject_emit_uevent, Kobject,
};
use crate::uevent::UeventAction;
use crate::{
    FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat, UserIo, POLL_HUP, POLL_IN,
    POLL_OUT, POLL_RDNORM, POLL_WRNORM,
};

/// `SCSI_GENERIC_MAJOR`.
pub const SCSI_GENERIC_MAJOR: u32 = 21;
/// `SG_MAX_QUEUE`: the requests one open file can have.
pub const SG_MAX_QUEUE: usize = 16;
/// `SG_MAX_DEVS`.
const MAX_DEVICES: usize = 32768;
/// `SG_DEF_RESERVED_SIZE`.
const DEFAULT_RESERVED: u32 = 8 * 4096;
/// `SG_MAX_CDB_SIZE`: the longest command a header can name.
const MAX_HEADER_CDB: usize = 252;
/// `SZ_SG_HEADER`: `struct sg_header`, the old interface's.
const OLD_HDR_LEN: usize = 36;
/// `SZ_256M`.
const MAX_DATA: u32 = 256 * 1024 * 1024;

const SG_FLAG_MMAP_IO: u32 = 4;
/// Queue the command behind the others, not before them.
const SG_FLAG_Q_AT_TAIL: u32 = 0x10;

const SG_GET_COMMAND_Q: u32 = 0x2270;
const SG_SET_COMMAND_Q: u32 = 0x2271;
const SG_GET_SCSI_ID: u32 = 0x2276;
const SG_SET_FORCE_LOW_DMA: u32 = 0x2279;
const SG_GET_LOW_DMA: u32 = 0x227a;
const SG_SET_FORCE_PACK_ID: u32 = 0x227b;
const SG_GET_PACK_ID: u32 = 0x227c;
const SG_GET_NUM_WAITING: u32 = 0x227d;
const SG_SET_DEBUG: u32 = 0x227e;
const SG_GET_SG_TABLESIZE: u32 = 0x227f;
const SG_NEXT_CMD_LEN: u32 = 0x2283;
const SG_GET_REQUEST_TABLE: u32 = 0x2286;
const SG_SET_KEEP_ORPHAN: u32 = 0x2287;
const SG_GET_KEEP_ORPHAN: u32 = 0x2288;
const SG_GET_ACCESS_COUNT: u32 = 0x2289;
const SG_GET_TRANSFORM: u32 = 0x2205;
const BLKSECTGET: u32 = 0x1267;
/// The block size of the filesystem of `/dev`. Its number is also that of
/// `SCSI_IOCTL_TEST_UNIT_READY`, which nobody gets to for that reason.
pub(crate) const FIGETBSZ: u32 = 2;
pub(crate) const BLOCK_SIZE_OF_DEV: i32 = 4096;

const O_ACCMODE: u32 = 3;
const O_RDONLY: u32 = 0;
const O_RDWR: u32 = 2;
const O_EXCL: u32 = 0o200;
const O_NONBLOCK: u32 = 0o4000;

const CAP_SYS_RAWIO: u32 = 17;

fn now_ms() -> u32 {
    (narf_time::monotonic_ns() / 1_000_000) as u32
}

// ── Requests ───────────────────────────────────────────────────────────

/// How far a request is (`Sg_request.done`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Progress {
    /// With the device, or on the way there.
    Active,
    /// The answer waits to be fetched.
    Done,
}

/// `struct sg_request`.
struct Request {
    id: u64,
    /// While the request is active, `duration` is when it was made.
    header: SgIoHdr,
    /// Made by `SG_IO`, which fetches the answer itself.
    io_owned: bool,
    /// Its data are in the reserved buffer.
    reserved: bool,
    progress: Progress,
    opcode: u8,
    /// With whoever carries the command out while it is active.
    command: Option<Command>,
    sense: [u8; scsi_device::SENSE_SIZE],
}

/// What is sent to the device, and what comes back.
struct Command {
    cdb: [u8; scsi_device::MAX_CDB],
    cdb_len: usize,
    to_device: bool,
    timeout_ms: u32,
    data: Vec<u8>,
    /// Where in the caller's memory the data of a new-style request go once
    /// it is over.
    back_to: Option<UserPieces>,
}

impl Command {
    fn run(&mut self, device: &ScsiDevice) -> ScsiResult {
        let data = match self.to_device {
            _ if self.data.is_empty() => ScsiData::None,
            true => ScsiData::Out(&self.data),
            false => ScsiData::In(&mut self.data),
        };
        device.execute(&self.cdb[..self.cdb_len], data, self.timeout_ms)
    }
}

/// What the ioctls set for an open file (`struct sg_fd`), and its requests.
struct FileState {
    requests: Vec<Request>,
    next_id: u64,
    /// In ticks of `USER_HZ`.
    timeout: i32,
    /// Size of the reserved buffer, which is not there before it is used.
    reserved: u32,
    /// More than one request at a time.
    command_queuing: bool,
    force_pack_id: bool,
    keep_orphan: bool,
    /// Length of the next old-style command, if not 0.
    next_cmd_len: usize,
}

/// An open `/dev/sg*`.
struct SgFile {
    node: TcbArc<SgNode>,
    /// Opened with `O_RDWR`.
    read_write: bool,
    state: IrqSafeSpinLock<FileState>,
    readiness: Readiness,
}

/// `sg_poll`.
fn poll_mask(state: &FileState, detached: bool) -> u32 {
    let mut mask = 0;
    let ready = |r: &Request| r.progress == Progress::Done && !r.io_owned;
    if state.requests.iter().any(ready) {
        mask |= POLL_IN | POLL_RDNORM;
    }
    let room = if state.command_queuing {
        SG_MAX_QUEUE
    } else {
        1
    };
    if detached {
        mask |= POLL_HUP;
    } else if state.requests.len() < room {
        mask |= POLL_OUT | POLL_WRNORM;
    }
    mask
}

impl SgFile {
    /// Change the state, and tell those who poll what came of it.
    fn update<R>(&self, change: impl FnOnce(&mut FileState) -> R) -> R {
        const ALL: u32 = POLL_IN | POLL_RDNORM | POLL_OUT | POLL_WRNORM | POLL_HUP;
        let mut state = self.state.lock();
        let answered = |s: &FileState| {
            s.requests
                .iter()
                .filter(|r| r.progress == Progress::Done)
                .count()
        };
        let before = answered(&state);
        let result = change(&mut state);
        let mask = poll_mask(&state, self.node.device.is_gone());
        // Each answer wakes those who wait, not only the first.
        let event = if answered(&state) > before {
            mask & (POLL_IN | POLL_RDNORM)
        } else {
            0
        };
        self.readiness.set_event(mask, ALL & !mask, event);
        result
    }

    /// `sg_add_request`.
    fn add_request(&self, io_owned: bool) -> Result<u64, i64> {
        self.update(|state| {
            let room = if state.command_queuing {
                SG_MAX_QUEUE
            } else {
                1
            };
            if state.requests.len() >= room {
                return Err(EDOM);
            }
            state.requests.try_reserve(1).map_err(|_| ENOMEM)?;
            let id = state.next_id;
            state.next_id += 1;
            state.requests.push(Request {
                id,
                header: SgIoHdr {
                    duration: now_ms(),
                    ..Default::default()
                },
                io_owned,
                reserved: false,
                progress: Progress::Active,
                opcode: 0,
                command: None,
                sense: [0; scsi_device::SENSE_SIZE],
            });
            Ok(id)
        })
    }

    /// `sg_remove_request`.
    fn remove_request(&self, id: u64) -> Option<Request> {
        self.update(|state| {
            let at = state.requests.iter().position(|r| r.id == id)?;
            Some(state.requests.remove(at))
        })
    }

    /// `sg_common_write` and `sg_start_req`: what is wrong with a request, or
    /// the command to send. `written` are the data of an old-style request.
    fn prepare(
        &self,
        id: u64,
        mut header: SgIoHdr,
        cdb: &[u8],
        timeout_ms: u32,
        written: Option<Vec<u8>>,
        ctx: &dyn IoctlContext,
    ) -> Result<Command, i64> {
        header.status = 0;
        header.masked_status = 0;
        header.msg_status = 0;
        header.info = 0;
        header.host_status = 0;
        header.driver_status = 0;
        header.resid = 0;
        if header.dxfer_len >= MAX_DATA {
            return Err(EINVAL);
        }
        let mut command = Command {
            cdb: [0; scsi_device::MAX_CDB],
            cdb_len: cdb.len(),
            to_device: header.dxfer_direction == SG_DXFER_TO_DEV,
            timeout_ms,
            data: Vec::new(),
            back_to: None,
        };
        command
            .cdb
            .get_mut(..cdb.len())
            .ok_or(EINVAL)?
            .copy_from_slice(cdb);
        let has_data = header.dxfer_len != 0 && header.dxfer_direction != SG_DXFER_NONE;
        if has_data {
            let len = header.dxfer_len as usize;
            if header.dxfer_len > self.node.device.max_transfer() {
                // More than a request can be of (`blk_rq_append_bio`).
                return Err(EINVAL);
            }
            if let Some(data) = written {
                command.data = data;
            } else if header.dxferp == 0 && header.iovec_count == 0 {
                // They stay in the kernel.
                command.data = zeroed(len)?;
            } else {
                let pieces = UserPieces::new(ctx, header.dxferp, len, header.iovec_count)?;
                command.data = pieces.load(ctx)?;
                command.back_to = (!command.to_device).then_some(pieces);
            }
        }
        if self.node.device.is_gone() {
            return Err(ENODEV);
        }
        self.update(|state| {
            let in_use = state.requests.iter().any(|r| r.reserved);
            let reserved = has_data && header.dxfer_len <= state.reserved && !in_use;
            if let Some(r) = state.requests.iter_mut().find(|r| r.id == id) {
                header.duration = r.header.duration;
                r.header = header;
                r.opcode = cdb[0];
                r.reserved = reserved;
            }
        });
        Ok(command)
    }

    /// `sg_new_write` up to where the command is sent, for a header at `at`.
    fn prepare_new(
        &self,
        id: u64,
        at: u64,
        filter: bool,
        ctx: &dyn IoctlContext,
    ) -> Result<Command, i64> {
        let header = SgIoHdr::read(ctx, at)?;
        if header.interface_id != INTERFACE_ID {
            return Err(ENOSYS);
        }
        if header.flags & SG_FLAG_MMAP_IO != 0 {
            return Err(EINVAL);
        }
        let len = usize::from(header.cmd_len);
        if header.cmdp == 0 || !(6..=MAX_HEADER_CDB).contains(&len) {
            return Err(EMSGSIZE);
        }
        let mut cdb = [0u8; MAX_HEADER_CDB];
        let cdb = &mut cdb[..len];
        ctx.read(header.cmdp, cdb).map_err(|_| EFAULT)?;
        // `sg_allow_access`, for a file that is not open for both reading and
        // writing. A scanner takes anything.
        const TYPE_SCANNER: u8 = 6;
        let device = &self.node.device;
        let anything = !filter || device.info().kind == TYPE_SCANNER || ctx.capable(CAP_SYS_RAWIO);
        device
            .check_command(cdb, anything, ctx.writable())
            .map_err(refused)?;
        self.prepare(id, header, cdb, header.timeout, None, ctx)
    }

    /// `sg_rq_end_io`.
    fn finish(&self, id: u64, command: Command, result: &ScsiResult) {
        self.update(|state| {
            let Some(r) = state.requests.iter_mut().find(|r| r.id == id) else {
                return;
            };
            r.header.resid = result.resid as i32;
            r.header.status = result.status;
            r.header.masked_status = masked_status(result.status);
            r.header.host_status = result.host.into();
            if result.sense_len != 0 {
                r.sense = result.sense;
            }
            r.header.duration = now_ms().wrapping_sub(r.header.duration);
            r.command = Some(command);
            r.progress = Progress::Done;
        });
    }

    /// The answer to a request, fetched and forgotten (`sg_new_read`).
    fn answer_new(&self, r: Request, at: u64, count: usize, ctx: &dyn IoctlContext) -> Answer {
        let mut header = r.header;
        let status = (|| {
            if count < SG_IO_HDR_LEN {
                return Err(EINVAL);
            }
            header.sb_len_wr = 0;
            if header.mx_sb_len > 0 && header.sbp != 0 && has_sense(&r) {
                let len = (8 + usize::from(r.sense[7]))
                    .min(r.sense.len())
                    .min(header.mx_sb_len.into());
                ctx.write(header.sbp, &r.sense[..len]).map_err(|_| EFAULT)?;
                header.driver_status = DRIVER_SENSE;
                header.sb_len_wr = len as u8;
            }
            if header.masked_status != 0 || header.host_status != 0 || header.driver_status != 0 {
                header.info |= SG_INFO_CHECK;
            }
            header.write(ctx, at)
        })();
        let data = match &r.command {
            Some(Command {
                back_to: Some(pieces),
                data,
                ..
            }) => pieces.store(ctx, data),
            _ => Ok(()),
        };
        status.and(data).map(|()| count as u64)
    }

    /// `sg_read` of the answer to an old-style request.
    fn answer_old(&self, r: Request, at: u64, count: usize, ctx: &dyn IoctlContext) -> Answer {
        let h = &r.header;
        let sense = has_sense(&r);
        // Best ignored, says Linux.
        let result = match u8::try_from(h.host_status).unwrap_or(u8::MAX) {
            host_status::DID_OK | host_status::DID_PASSTHROUGH | host_status::DID_SOFT_ERROR => 0,
            host_status::DID_NO_CONNECT | host_status::DID_BUS_BUSY | host_status::DID_TIME_OUT => {
                EBUSY
            }
            host_status::DID_ERROR if r.sense[0] == 0 && h.masked_status == 0 => 0,
            _ => EIO,
        };
        if count < OLD_HDR_LEN {
            return if result == 0 { Ok(0) } else { Err(EIO) };
        }
        let twelve_byte = r.opcode >= 0xc0 && h.cmd_len == 12;
        let driver_status = if sense { DRIVER_SENSE } else { 0 };
        let status = u32::from(twelve_byte)
            | u32::from(h.masked_status & 0x1f) << 1
            | u32::from(h.host_status & 0xff) << 6
            | u32::from(driver_status) << 14;
        // Kept in `timeout`, as Linux does.
        let reply_len = h.timeout as i32;
        let mut old = [0u8; OLD_HDR_LEN];
        old[0..4].copy_from_slice(&reply_len.to_ne_bytes());
        old[4..8].copy_from_slice(&reply_len.to_ne_bytes());
        old[8..12].copy_from_slice(&h.pack_id.to_ne_bytes());
        old[12..16].copy_from_slice(&(result as i32).to_ne_bytes());
        old[16..20].copy_from_slice(&status.to_ne_bytes());
        if sense {
            old[20..].copy_from_slice(&r.sense[..16]);
        }
        ctx.write(at, &old).map_err(|_| EFAULT)?;
        let count = count.min(reply_len.max(0) as usize);
        if let (Some(command), Some(room)) = (&r.command, count.checked_sub(OLD_HDR_LEN)) {
            let len = room.min(command.data.len());
            ctx.write(at + OLD_HDR_LEN as u64, &command.data[..len])
                .map_err(|_| EFAULT)?;
        }
        Ok(count as u64)
    }

    /// `sg_write` in the old format: a header, the command, and the data.
    fn write_old(
        self: &TcbArc<Self>,
        old: &[u8; OLD_HDR_LEN],
        at: u64,
        count: usize,
        ctx: &dyn IoctlContext,
    ) -> Answer {
        let int = |i: usize| i32::from_ne_bytes([old[i], old[i + 1], old[i + 2], old[i + 3]]);
        let (reply_len, pack_id) = (int(4), int(8));
        let twelve_byte = old[16] & 1 != 0;
        if count < OLD_HDR_LEN + 6 {
            return Err(EIO);
        }
        let at = at + OLD_HDR_LEN as u64;
        let mut opcode = [0u8; 1];
        ctx.read(at, &mut opcode).map_err(|_| EFAULT)?;
        let opcode = opcode[0];
        let id = self.add_request(false)?;
        let command = (|| {
            let cmd_len = match self.update(|s| core::mem::take(&mut s.next_cmd_len)) {
                0 if opcode >= 0xc0 && twelve_byte => 12,
                0 => scsi_device::command_size(opcode),
                len => len,
            };
            // The user did not pass enough bytes for this command.
            let input = count.checked_sub(OLD_HDR_LEN + cmd_len).ok_or(EIO)?;
            // The caller made sure that it is not negative.
            let output = (reply_len as usize).saturating_sub(OLD_HDR_LEN);
            let len = input.max(output);
            let dxfer_direction = match (input, output) {
                (0, 0) => SG_DXFER_NONE,
                (0, _) => SG_DXFER_FROM_DEV,
                (_, 0) => SG_DXFER_TO_DEV,
                (_, _) => SG_DXFER_TO_FROM_DEV,
            };
            let mut cdb = [0u8; MAX_HEADER_CDB];
            let cdb = &mut cdb[..cmd_len];
            ctx.read(at, cdb).map_err(|_| EFAULT)?;
            self.node
                .device
                .check_command(cdb, true, true)
                .map_err(refused)?;
            if len > self.node.device.max_transfer() as usize {
                return Err(EINVAL);
            }
            let mut data = zeroed(len)?;
            ctx.read(at + cmd_len as u64, &mut data[..input])
                .map_err(|_| EFAULT)?;
            let header = SgIoHdr {
                dxfer_direction,
                cmd_len: cmd_len as u8,
                dxfer_len: len as u32,
                timeout: reply_len as u32,
                pack_id,
                ..Default::default()
            };
            let timeout = self.state.lock().timeout as u32;
            self.prepare(id, header, cdb, timeout.saturating_mul(10), Some(data), ctx)
        })();
        self.send(id, command, true)?;
        Ok(count as u64)
    }

    /// Have the command sent once the device gets to it, or give the request
    /// up if it is none (`blk_execute_rq_nowait`).
    fn send(
        self: &TcbArc<Self>,
        id: u64,
        command: Result<Command, i64>,
        at_head: bool,
    ) -> Result<(), i64> {
        match command {
            Ok(command) => {
                self.node.queue_job(
                    Job {
                        file: self.clone(),
                        id,
                        command,
                    },
                    at_head,
                );
                Ok(())
            }
            Err(errno) => {
                self.remove_request(id);
                Err(errno)
            }
        }
    }

    /// The first answer that `pack_id` (-1: any) names, to be fetched
    /// (`sg_get_rq_mark`); if there is none, whether one is still to come.
    fn take_answer(&self, pack_id: i32) -> Result<Request, bool> {
        self.update(|state| {
            let wanted =
                |r: &Request| !r.io_owned && (pack_id == -1 || r.header.pack_id == pack_id);
            let at = state
                .requests
                .iter()
                .position(|r| wanted(r) && r.progress == Progress::Done);
            match at {
                Some(at) => Ok(state.requests.remove(at)),
                None => Err(state
                    .requests
                    .iter()
                    .any(|r| wanted(r) && r.progress == Progress::Active)),
            }
        })
    }

    /// `SG_IO`.
    fn sg_io(&self, arg: u64, ctx: &dyn IoctlContext) -> Answer {
        if self.node.device.is_gone() {
            return Err(ENODEV);
        }
        self.update(|state| state.command_queuing = true);
        let id = self.add_request(true)?;
        let mut command = match self.prepare_new(id, arg, !self.read_write, ctx) {
            Ok(command) => command,
            Err(errno) => {
                self.remove_request(id);
                return Err(errno);
            }
        };
        let result = command.run(&self.node.device);
        self.finish(id, command, &result);
        let request = self.remove_request(id).ok_or(EIO)?;
        self.answer_new(request, arg, SG_IO_HDR_LEN, ctx).map(|_| 0)
    }

    /// `sg_ioctl`.
    fn ioctl(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Answer {
        let device = &self.node.device;
        let info = device.info();
        let get = || {
            let mut raw = [0u8; 4];
            ctx.read(arg, &mut raw).map_err(|_| EFAULT)?;
            Ok::<i32, i64>(i32::from_ne_bytes(raw))
        };
        let put = |value: i32| -> Answer {
            ctx.write(arg, &value.to_ne_bytes()).map_err(|_| EFAULT)?;
            Ok(0)
        };
        let present = || {
            if device.is_gone() {
                Err(ENODEV)
            } else {
                Ok(())
            }
        };
        let waiting = |r: &&Request| r.progress == Progress::Done && !r.io_owned;
        match cmd {
            SG_IO => self.sg_io(arg, ctx),
            SG_SET_TIMEOUT => {
                // What still fits an `int` in jiffies.
                const MOST: i32 = i32::MAX / 10;
                let ticks = get()?;
                if ticks < 0 {
                    return Err(EIO);
                }
                self.state.lock().timeout = ticks.min(MOST);
                Ok(0)
            }
            SG_GET_TIMEOUT => Ok(self.state.lock().timeout as u64),
            SG_SET_FORCE_LOW_DMA => Ok(0),
            SG_GET_LOW_DMA => put(0),
            SG_GET_SCSI_ID => {
                present()?;
                // `struct sg_scsi_id`.
                let mut id = [0u8; 32];
                let words = [
                    info.host_no,
                    info.channel,
                    info.id,
                    info.lun as u32,
                    info.kind.into(),
                ];
                for (to, word) in id.chunks_exact_mut(4).zip(words) {
                    to.copy_from_slice(&word.to_ne_bytes());
                }
                id[20..22].copy_from_slice(&info.cmd_per_lun.to_ne_bytes());
                id[22..24].copy_from_slice(&info.queue_depth.to_ne_bytes());
                ctx.write(arg, &id).map_err(|_| EFAULT)?;
                Ok(0)
            }
            SG_SET_FORCE_PACK_ID => {
                let on = get()? != 0;
                self.state.lock().force_pack_id = on;
                Ok(0)
            }
            SG_GET_PACK_ID => {
                let oldest = {
                    let state = self.state.lock();
                    let first = state.requests.iter().find(waiting);
                    first.map_or(-1, |r| r.header.pack_id)
                };
                put(oldest)
            }
            SG_GET_NUM_WAITING => {
                let count = self.state.lock().requests.iter().filter(waiting).count();
                put(count as i32)
            }
            SG_GET_SG_TABLESIZE => put(info.sg_tablesize.into()),
            SG_SET_RESERVED_SIZE => {
                let size = u32::try_from(get()?).map_err(|_| EINVAL)?;
                let size = reserved_size(size, device.max_transfer());
                let mut state = self.state.lock();
                if size != state.reserved && state.requests.iter().any(|r| r.reserved) {
                    return Err(EBUSY);
                }
                state.reserved = size;
                Ok(0)
            }
            SG_GET_RESERVED_SIZE => {
                let size = self.state.lock().reserved;
                put(size.min(device.max_transfer()) as i32)
            }
            SG_SET_COMMAND_Q => {
                let on = get()? != 0;
                self.update(|state| state.command_queuing = on);
                Ok(0)
            }
            SG_GET_COMMAND_Q => {
                let on = self.state.lock().command_queuing;
                put(on.into())
            }
            SG_SET_KEEP_ORPHAN => {
                let on = get()? != 0;
                self.state.lock().keep_orphan = on;
                Ok(0)
            }
            SG_GET_KEEP_ORPHAN => {
                let on = self.state.lock().keep_orphan;
                put(on.into())
            }
            SG_NEXT_CMD_LEN => {
                let len = get()?;
                if len > MAX_HEADER_CDB as i32 {
                    return Err(ENOMEM);
                }
                self.state.lock().next_cmd_len = len.max(0) as usize;
                Ok(0)
            }
            SG_GET_VERSION_NUM => scsi_ioctl(device, cmd, arg, ctx.writable(), ctx),
            SG_GET_ACCESS_COUNT => put(1),
            SG_GET_REQUEST_TABLE => {
                let table = self.request_table();
                ctx.write(arg, &table).map_err(|_| EFAULT)?;
                Ok(0)
            }
            SG_EMULATED_HOST => {
                present()?;
                put(info.emulated.into())
            }
            SG_SET_DEBUG => get().map(|_| 0),
            BLKSECTGET => put(device.max_transfer() as i32),
            SCSI_IOCTL_SEND_COMMAND
            | SCSI_IOCTL_GET_IDLUN
            | SCSI_IOCTL_GET_BUS_NUMBER
            | SCSI_IOCTL_PROBE_HOST
            | SG_GET_TRANSFORM
            | SG_SCSI_RESET => {
                present()?;
                scsi_ioctl(device, cmd, arg, ctx.writable(), ctx)
            }
            FIGETBSZ => put(BLOCK_SIZE_OF_DEV),
            // Not known to be harmless.
            _ if !self.read_write => Err(EPERM),
            _ => {
                present()?;
                scsi_ioctl(device, cmd, arg, ctx.writable(), ctx)
            }
        }
    }

    /// `sg_fill_request_table`: `struct sg_req_info` for each request.
    fn request_table(&self) -> [u8; 24 * SG_MAX_QUEUE] {
        let mut table = [0u8; 24 * SG_MAX_QUEUE];
        let state = self.state.lock();
        for (to, r) in table.chunks_exact_mut(24).zip(&state.requests) {
            let h = &r.header;
            let (progress, duration) = match r.progress {
                Progress::Active => (1, now_ms().wrapping_sub(h.duration)),
                Progress::Done => (2, h.duration),
            };
            to[0] = progress;
            to[2] = r.io_owned.into();
            to[3] = u8::from(h.masked_status != 0 || h.host_status != 0 || h.driver_status != 0);
            to[4..8].copy_from_slice(&h.pack_id.to_ne_bytes());
            to[8..16].copy_from_slice(&h.usr_ptr.to_ne_bytes());
            to[16..20].copy_from_slice(&duration.to_ne_bytes());
        }
        table
    }
}

/// CHECK CONDITION, or sense data without it.
fn has_sense(r: &Request) -> bool {
    r.header.masked_status & 1 != 0 || r.sense[0] & 0x70 == 0x70
}

/// The size that a reserved buffer gets (`sg_build_reserve`).
fn reserved_size(wanted: u32, most: u32) -> u32 {
    wanted.min(most).max(4096).next_multiple_of(512)
}

impl UserIo for TcbArc<SgFile> {
    fn read_user(&self, at: u64, count: usize, ctx: &dyn IoctlContext) -> Answer {
        let mut pack_id = -1;
        if self.state.lock().force_pack_id && count >= OLD_HDR_LEN {
            // `get_sg_io_pack_id`: a negative `reply_len` is a new header.
            let mut old = [0u8; 12];
            ctx.read(at, &mut old).map_err(|_| EFAULT)?;
            let int = |i: usize| i32::from_ne_bytes([old[i], old[i + 1], old[i + 2], old[i + 3]]);
            if int(4) >= 0 {
                pack_id = int(8);
            } else if count >= SG_IO_HDR_LEN {
                let mut raw = [0u8; 4];
                ctx.read(at + 48, &mut raw).map_err(|_| EFAULT)?;
                pack_id = i32::from_ne_bytes(raw);
            }
        }
        match self.take_answer(pack_id) {
            Ok(r) if r.header.interface_id != 0 => self.answer_new(r, at, count, ctx),
            Ok(r) => self.answer_old(r, at, count, ctx),
            Err(false) if self.node.device.is_gone() && !ctx.nonblocking() => Err(ENODEV),
            Err(_) => Err(EAGAIN),
        }
    }

    fn write_user(&self, at: u64, count: usize, ctx: &dyn IoctlContext) -> Answer {
        if self.node.device.is_gone() {
            return Err(ENODEV);
        }
        if count < OLD_HDR_LEN {
            return Err(EIO);
        }
        let mut old = [0u8; OLD_HDR_LEN];
        ctx.read(at, &mut old).map_err(|_| EFAULT)?;
        if i32::from_ne_bytes([old[4], old[5], old[6], old[7]]) >= 0 {
            return self.write_old(&old, at, count, ctx);
        }
        if count < SG_IO_HDR_LEN {
            return Err(EINVAL);
        }
        self.update(|state| state.command_queuing = true);
        let id = self.add_request(false)?;
        let command = self.prepare_new(id, at, false, ctx);
        let at_tail = {
            let state = self.state.lock();
            let r = state.requests.iter().find(|r| r.id == id);
            r.is_some_and(|r| r.header.flags & SG_FLAG_Q_AT_TAIL != 0)
        };
        self.send(id, command, !at_tail)?;
        Ok(count as u64)
    }
}

// ── The device ─────────────────────────────────────────────────────────

/// A command on its way to the device.
struct Job {
    file: TcbArc<SgFile>,
    id: u64,
    command: Command,
}

/// The jobs of a device, and whether a task is at them ([`run_jobs`]).
struct Jobs {
    queue: narf_lib::tcb_arena::TcbDeque<Job>,
    running: bool,
}

/// Owner, mode and ACL of the node, as in [`crate::hidraw`].
#[derive(Clone)]
struct NodeMeta {
    uid: u32,
    gid: u32,
    perms: u16,
    access_acl: Option<narf_lib::tcb_arena::TcbVec<u8>>,
}

const ACL_XATTR: &str = "system.posix_acl_access";

/// Who has the device open.
struct OpenState {
    files: narf_lib::tcb_arena::TcbVec<TcbArc<SgFile>>,
    exclusive: bool,
    /// The device is gone (`detaching`), and sysfs knows.
    detached: bool,
}

/// `struct sg_device`.
struct SgNode {
    minor: u32,
    device: TcbArc<ScsiDevice>,
    open: IrqSafeSpinLock<OpenState>,
    jobs: IrqSafeSpinLock<Jobs>,
    meta: IrqSafeSpinLock<NodeMeta>,
    /// Its class device, once it is there.
    kobject: IrqSafeSpinLock<Option<TcbArc<Kobject>>>,
}

/// `sg_index_idr`. A minor is free again once its device is gone and nobody
/// has it open any more.
static NODES: IrqSafeSpinLock<TcbVec<TcbArc<SgNode>>> = IrqSafeSpinLock::new(TcbVec::new());

/// Carry out what is queued for a device, in a task of its own: a command may
/// take minutes, and the drivers let other tasks run while they wait only
/// where there is a stack to leave. The task is not preempted, as it may have
/// a driver's request gate.
async fn run_jobs(node: TcbArc<SgNode>) {
    loop {
        let job = {
            let mut jobs = node.jobs.lock();
            let job = jobs.queue.pop_front();
            jobs.running = job.is_some();
            job
        };
        let Some(Job {
            file,
            id,
            mut command,
        }) = job
        else {
            return;
        };
        let result = command.run(&node.device);
        file.finish(id, command, &result);
        drop(file);
        narf_scheduler::yield_now().await;
    }
}

impl SgNode {
    fn queue_job(self: &TcbArc<Self>, job: Job, at_head: bool) {
        let start = {
            let mut jobs = self.jobs.lock();
            if at_head {
                jobs.queue.push_front(job);
            } else {
                jobs.queue.push_back(job);
            }
            !core::mem::replace(&mut jobs.running, true)
        };
        if start {
            narf_scheduler::spawn_stackful_with_options(
                run_jobs(self.clone()),
                narf_scheduler::StackfulOptions {
                    no_preempt: true,
                    ..Default::default()
                },
            );
        }
    }

    fn rdev(&self) -> u64 {
        crate::devfs::linux_makedev(SCSI_GENERIC_MAJOR, self.minor)
    }

    fn name(&self) -> String {
        format!("sg{}", self.minor)
    }

    /// `sg_open`. `WouldBlock` says to try again.
    fn open(self: &TcbArc<Self>, flags: u32) -> Result<OpenSg, FsError> {
        let exclusive = flags & O_EXCL != 0;
        if exclusive && flags & O_ACCMODE == O_RDONLY {
            return Err(FsError::OperationNotPermitted);
        }
        if self.device.is_gone() {
            // Its number is no device's.
            return Err(FsError::NoDevice);
        }
        let file = TcbArc::new(SgFile {
            node: self.clone(),
            read_write: flags & O_ACCMODE == O_RDWR,
            state: IrqSafeSpinLock::new(FileState {
                requests: Vec::new(),
                next_id: 0,
                timeout: 60 * 100,
                reserved: reserved_size(DEFAULT_RESERVED, self.device.max_transfer()),
                command_queuing: false,
                force_pack_id: false,
                keep_orphan: false,
                next_cmd_len: 0,
            }),
            readiness: Readiness::new(POLL_OUT | POLL_WRNORM),
        });
        let mut open = self.open.lock();
        if open.detached {
            return Err(FsError::NoDevice);
        }
        let busy = if exclusive {
            !open.files.is_empty()
        } else {
            open.exclusive
        };
        if busy {
            return Err(if flags & O_NONBLOCK != 0 {
                FsError::Busy
            } else {
                FsError::WouldBlock
            });
        }
        open.exclusive = exclusive;
        open.files.push(file.clone());
        Ok(OpenSg {
            node: self.clone(),
            file: Some(file),
        })
    }

    /// `sg_release`.
    fn release(&self, file: &TcbArc<SgFile>) {
        let unused = {
            let mut open = self.open.lock();
            open.files.retain(|f| !TcbArc::ptr_eq(f, file));
            open.exclusive = false;
            // `detach` sees to it otherwise.
            open.files.is_empty() && open.detached
        };
        // Answers that nobody fetched.
        file.update(|state| {
            state.requests.retain(|r| r.progress == Progress::Active);
        });
        if unused {
            forget(self);
        }
    }

    /// `sg_remove_device`: whoever waits has to look again.
    fn detach(&self) {
        let files = {
            let mut open = self.open.lock();
            open.detached = true;
            open.files.clone()
        };
        for file in &files {
            file.update(|_| {});
        }
        if files.is_empty() {
            forget(self);
        }
    }
}

fn forget(node: &SgNode) {
    NODES
        .lock()
        .retain(|n| !core::ptr::eq(TcbArc::as_ptr(n), node));
}

/// `/dev/sg<N>`: what a path leads to, or an open one.
struct OpenSg {
    node: TcbArc<SgNode>,
    file: Option<TcbArc<SgFile>>,
}

impl core::fmt::Debug for OpenSg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenSg")
            .field("minor", &self.node.minor)
            .field("open", &self.file.is_some())
            .finish()
    }
}

impl Drop for OpenSg {
    fn drop(&mut self) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        if let Some(file) = self.file.take() {
            self.node.release(&file);
        }
    }
}

impl FileOps for OpenSg {
    /// Only [`UserIo`] can do it: a request holds pointers.
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async { Err(FsError::InvalidData) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async { Err(FsError::InvalidData) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn sync_io(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        true
    }

    fn user_io(&self) -> Option<&dyn UserIo> {
        self.file.as_ref().map(|f| f as &dyn UserIo)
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
        Box::pin(async move {
            let file = self.file.as_ref().ok_or(FsError::BadFd)?;
            Ok(errno_answer(file.ioctl(cmd, arg, context)))
        })
    }

    fn open_with(
        &self,
        flags: u32,
        _context: &dyn IoctlContext,
    ) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let open = self.node.open(flags)?;
        Ok(Some(TcbArc::new(open)))
    }

    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: self.node.meta.lock().perms,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.node.rdev()
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        crate::devfs::char_device_inode(self.node.rdev())
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let meta = self.node.meta.lock();
        (meta.uid, meta.gid)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            {
                let mut meta = self.node.meta.lock();
                meta.uid = uid;
                meta.gid = gid;
            }
            Box::pin(async { Ok(()) })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            self.node.meta.lock().perms = perms & 0o7777;
            Box::pin(async { Ok(()) })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn get_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, Vec<u8>> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            let acl = self
                .node
                .meta
                .lock()
                .access_acl
                .as_ref()
                .map(|acl| acl.as_slice().to_vec());
            let r = acl.filter(|_| name == ACL_XATTR).ok_or(FsError::NotFound);
            Box::pin(async move { r })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn set_xattr<'a>(&'a self, name: &'a str, value: &'a [u8], _flags: u32) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            let r = if name == ACL_XATTR {
                self.node.meta.lock().access_acl = Some(value.iter().copied().collect());
                Ok(())
            } else {
                Err(FsError::Unsupported)
            };
            Box::pin(async move { r })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn list_xattr<'a>(&'a self) -> FsFuture<'a, Vec<u8>> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            let mut out = Vec::new();
            if self.node.meta.lock().access_acl.is_some() {
                out.extend_from_slice(ACL_XATTR.as_bytes());
                out.push(0);
            }
            Box::pin(async move { Ok(out) })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn remove_xattr<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            let r = if name == ACL_XATTR && self.node.meta.lock().access_acl.take().is_some() {
                Ok(())
            } else {
                Err(FsError::NotFound)
            };
            Box::pin(async move { r })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        match self.file.as_ref().map(|f| &f.readiness) {
            Some(cell) => {
                f(cell);
                true
            }
            None => false,
        }
    }

    fn poll_readiness(&self) -> u32 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.file.as_ref().map_or(0, |f| f.readiness.mask())
    }

    /// `nonseekable_open`.
    fn is_stream(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        true
    }
}

/// An answer as the ioctl layer passes it on, where an errno is a value too.
pub(crate) fn errno_answer(answer: Answer) -> u64 {
    answer.unwrap_or_else(|errno| (-errno) as u64)
}

// ── devfs ──────────────────────────────────────────────────────────────

fn lookup(name: &str) -> Option<TcbArc<dyn FileOps>> {
    let minor: u32 = name.strip_prefix("sg")?.parse().ok()?;
    let node = NODES.lock().iter().find(|n| n.minor == minor).cloned()?;
    // No `sg01`, and no device that is gone.
    if node.name() != name || node.device.is_gone() {
        return None;
    }
    Some(TcbArc::new(OpenSg { node, file: None }))
}

/// The devices there are, in the order they came: `sg0`, ...
pub fn names() -> Vec<String> {
    let nodes = NODES.lock().clone();
    nodes
        .iter()
        .filter(|n| !n.device.is_gone())
        .map(|n| n.name())
        .collect()
}

fn enumerate() -> Vec<(String, FileType)> {
    let named = names().into_iter();
    named.map(|name| (name, FileType::Special)).collect()
}

// ── sysfs and uevents ──────────────────────────────────────────────────

const CLASS: &str = "scsi_generic";

/// `device_create` of the class device, and the link back to it.
fn build_sysfs(node: &SgNode) -> TcbArc<Kobject> {
    let name = node.name();
    let parent = block_host::materialize_scsi(node.device.info());
    let glue_parent = parent.clone().unwrap_or_else(|| {
        let devices = get_or_create_child(&get_root(), "devices");
        get_or_create_child(&devices, "virtual")
    });
    let glue = get_or_create_child(&glue_parent, CLASS);
    let sg = Kobject::new_child(glue, name.clone());
    let devt = format!("{SCSI_GENERIC_MAJOR}:{}", node.minor);
    let dev = format!("{devt}\n");
    kobject_add_attr(&sg, "dev", move || dev.clone());
    kobject_add_uevent_attr(
        &sg,
        format!(
            "MAJOR={SCSI_GENERIC_MAJOR}\nMINOR={}\nDEVNAME={name}\n",
            node.minor
        ),
    );
    let class = format!("/sys/class/{CLASS}");
    sg.add_symlink("subsystem", block_host::rel_link(&sg.path(), &class));
    if let Some(parent) = &parent {
        sg.add_symlink("device", block_host::rel_link(&sg.path(), &parent.path()));
        parent.add_symlink("generic", block_host::rel_link(&parent.path(), &sg.path()));
    }
    class_register(CLASS).add_symlink(name, block_host::rel_link(&class, &sg.path()));
    let chars = get_or_create_child(&get_or_create_child(&get_root(), "dev"), "char");
    chars.add_symlink(devt, block_host::rel_link(&chars.path(), &sg.path()));
    sg
}

fn remove_sysfs(node: &SgNode, sg: &Kobject) {
    let name = node.name();
    let info = node.device.info();
    class_register(CLASS).remove_symlink(&name);
    if let Some(chars) = get_root()
        .get_child("dev")
        .and_then(|d| d.get_child("char"))
    {
        chars.remove_symlink(&format!("{SCSI_GENERIC_MAJOR}:{}", node.minor));
    }
    // Its parent's directory may be gone before it.
    kobject_emit_uevent(sg, UeventAction::Remove);
    let parent = block_host::scsi_kobject(info).or_else(|| {
        let devices = get_root().get_child("devices")?;
        devices.get_child("virtual")
    });
    if let Some(glue) = parent.as_ref().and_then(|p| p.get_child(CLASS)) {
        glue.remove_child(&name);
    }
    if let Some(parent) = parent {
        parent.remove_symlink("generic");
    }
    block_host::dematerialize_scsi(info);
}

/// `sg_add_device`.
fn attach(device: &TcbArc<ScsiDevice>) {
    let node = {
        let mut nodes = NODES.lock();
        // The hook tells of every device when it is installed again.
        if nodes.iter().any(|n| TcbArc::ptr_eq(&n.device, device)) {
            return;
        }
        let taken = |minor: u32| nodes.iter().any(|n| n.minor == minor);
        let Some(minor) = (0..MAX_DEVICES as u32).find(|m| !taken(*m)) else {
            return;
        };
        let node = TcbArc::new(SgNode {
            minor,
            device: device.clone(),
            open: IrqSafeSpinLock::new(OpenState {
                files: narf_lib::tcb_arena::TcbVec::new(),
                exclusive: false,
                detached: false,
            }),
            jobs: IrqSafeSpinLock::new(Jobs {
                queue: narf_lib::tcb_arena::TcbDeque::new(),
                running: false,
            }),
            // `devtmpfs` makes it `root:root 0600`.
            meta: IrqSafeSpinLock::new(NodeMeta {
                uid: 0,
                gid: 0,
                perms: 0o600,
                access_acl: None,
            }),
            kobject: IrqSafeSpinLock::new(None),
        });
        nodes.push(node.clone());
        node
    };
    let sg = build_sysfs(&node);
    *node.kobject.lock() = Some(sg.clone());
    kobject_emit_uevent(&sg, UeventAction::Add);
    if device.is_gone() {
        // It went while this was at it, and the hook may have found no node.
        take_away(&node);
    }
}

/// `sg_remove_device`. Once for each node.
fn take_away(node: &SgNode) {
    let Some(sg) = node.kobject.lock().take() else {
        return;
    };
    remove_sysfs(node, &sg);
    node.detach();
}

fn device_changed(device: &TcbArc<ScsiDevice>, change: Change) {
    match change {
        Change::Added => attach(device),
        Change::Removed => {
            let node = {
                let nodes = NODES.lock();
                nodes
                    .iter()
                    .find(|n| TcbArc::ptr_eq(&n.device, device))
                    .cloned()
            };
            if let Some(node) = node {
                take_away(&node);
            }
        }
    }
}

/// `init_sg`: the class, the devfs provider and the hook that tells of the
/// SCSI devices, those there are already included. Can be done again.
pub fn populate_scsi_generic_class() {
    class_register(CLASS);
    crate::devfs::register_provider(crate::devfs::DeviceProvider {
        name: "scsi_generic",
        lookup,
        lookup_dir: |_| None,
        enumerate,
    });
    scsi_device::set_change_hook(device_changed);
}
