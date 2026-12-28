// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NVMe controller character devices (`/dev/nvme<C>`) — admin passthrough.
//!
//! Linux exposes each NVMe controller as a character device
//! (`drivers/nvme/host/core.c`, the `nvme` char class) whose `ioctl`
//! accepts `NVME_IOCTL_ADMIN_CMD` / `NVME_IOCTL_ADMIN64_CMD`
//! (`include/uapi/linux/nvme_ioctl.h`). `smartctl -d nvme /dev/nvme0`
//! and `nvme-cli` drive the controller entirely through that interface:
//! Identify Controller/Namespace, Get Log Page (SMART/Health, error
//! log, firmware slot), etc.
//!
//! This module implements the controller char node on top of
//! [`crate::admin_passthrough_at`]. One node per controller is registered as
//! `/dev/nvme<C>` by the probe path; its [`FileOps::ioctl_user`] decodes
//! the passthrough struct — including the nested `addr` data pointer —
//! through the fault-contained [`IoctlContext`], so this driver never
//! dereferences a process address itself.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use narf_filesystem::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};

use super::admin::AdminSqe;

/// Char major of `/dev/nvme<C>`. Linux allocates the `nvme` major
/// dynamically; NARF uses a stable one from the LOCAL/EXPERIMENTAL range,
/// with the controller instance as the minor.
pub const NVME_CHAR_MAJOR: u32 = 240;

// ── ioctl numbers (uapi/linux/nvme_ioctl.h, magic 'N' = 0x4E) ─────────

/// `_IO('N', 0x40)` — return the namespace id of the opened handle.
pub const NVME_IOCTL_ID: u32 = 0x0000_4E40;
/// `_IOWR('N', 0x41, struct nvme_passthru_cmd)` (72-byte struct).
pub const NVME_IOCTL_ADMIN_CMD: u32 = 0xC048_4E41;
/// `_IOWR('N', 0x43, struct nvme_passthru_cmd)` — I/O command passthrough.
pub const NVME_IOCTL_IO_CMD: u32 = 0xC048_4E43;
/// `_IOW('N', 0x42, struct nvme_user_io)` (48-byte struct).
pub const NVME_IOCTL_SUBMIT_IO: u32 = 0x4030_4E42;
/// `_IOWR('N', 0x47, struct nvme_passthru_cmd64)` (80-byte struct, u64 result).
pub const NVME_IOCTL_ADMIN64_CMD: u32 = 0xC050_4E47;
/// `_IOWR('N', 0x48, struct nvme_passthru_cmd64)` — 64-bit I/O passthrough.
pub const NVME_IOCTL_IO64_CMD: u32 = 0xC050_4E48;
/// `_IO('N', 0x44)` — reset the controller (Linux `nvme_reset_ctrl`).
pub const NVME_IOCTL_RESET: u32 = 0x0000_4E44;
/// `_IO('N', 0x45)` — subsystem reset. Fabrics only in Linux
/// (`nvme_subsys_reset` needs a subsystem with a reset path); a
/// PCIe controller has none, so this stays refused.
pub const NVME_IOCTL_SUBSYS_RESET: u32 = 0x0000_4E45;
/// `_IO('N', 0x46)` — rescan namespaces (Linux `nvme_rescan_ctrl`).
pub const NVME_IOCTL_RESCAN: u32 = 0x0000_4E46;

/// `sizeof(struct nvme_passthru_cmd)`.
const PASSTHRU_CMD_LEN: usize = 72;
/// `sizeof(struct nvme_passthru_cmd64)`.
const PASSTHRU_CMD64_LEN: usize = 80;
/// Offset of the `result` field in `nvme_passthru_cmd` (u32).
const RESULT_OFF_32: usize = 68;
/// Offset of the `result` field in `nvme_passthru_cmd64` (u64).
const RESULT_OFF_64: usize = 72;

/// Upper bound on a single passthrough data transfer. Mirrors the page
/// cap in [`crate::Controller::admin_passthrough`]; anything larger is
/// rejected with `EINVAL` rather than attempted.
const MAX_PASSTHRU_DATA: u32 = 2 * 1024 * 1024;

const CAP_SYS_ADMIN: u32 = 21;

// ── who may send which command (`nvme_cmd_allowed`) ───────────────────

/// Commands Supported and Effects log entry (`NVME_CMD_EFFECTS_*`,
/// include/linux/nvme.h): the controller supports the command.
pub(super) const EFFECTS_CSUPP: u32 = 1 << 0;
/// The command may change the contents of logical blocks.
pub(super) const EFFECTS_LBCC: u32 = 1 << 1;
/// Submission and execution restrictions.
pub(super) const EFFECTS_CSE_MASK: u32 = 0x7 << 16;
/// The command takes a UUID index.
const EFFECTS_UUID_SEL: u32 = 1 << 19;
/// What the command reaches (namespace, controller, ...).
const EFFECTS_SCOPE_MASK: u32 = 0xfff << 20;

/// `nvme_fabrics_command`; `nvme_cmd_vendor_start` is the next opcode.
const OPC_FABRICS: u8 = 0x7f;

/// Whether an I/O command is open to a caller without `CAP_SYS_ADMIN`
/// (Linux `nvme_cmd_allowed` for a namespace): the controller lists it as
/// supported, it has no effect beyond the contents of blocks, and one that
/// changes them or sends data to the controller needs a descriptor open for
/// writing. `effects` is [`super::Controller::io_command_effects`].
pub(super) fn io_cmd_unprivileged(opcode: u8, effects: u32, open_for_write: bool) -> bool {
    const HARMLESS: u32 = EFFECTS_CSUPP | EFFECTS_LBCC | EFFECTS_UUID_SEL | EFFECTS_SCOPE_MASK;
    opcode < OPC_FABRICS
        && effects & EFFECTS_CSUPP != 0
        && effects & !HARMLESS == 0
        && (open_for_write || (opcode & 1 == 0 && effects & EFFECTS_LBCC == 0))
}

/// Whether an admin command is open to a caller without `CAP_SYS_ADMIN`
/// (Linux `nvme_cmd_allowed` without a namespace): only the Identify pages
/// needed to build I/O commands.
pub(super) fn admin_cmd_unprivileged(opcode: u8, cdw10: u32) -> bool {
    // CNS: namespace, controller, and their command-set specific and
    // independent forms.
    opcode == super::admin::OPC_IDENTIFY && matches!(cdw10 as u8, 0x00 | 0x01 | 0x05 | 0x06 | 0x08)
}

/// Whether an admin command is a Set Features of a feature the driver manages
/// itself, which userspace may not change whatever its privilege (Linux
/// `nvme_admin_cmd_allowed`).
pub(super) fn sets_driver_feature(opcode: u8, cdw10: u32) -> bool {
    // FID: Number of Queues, Autonomous Power State Transition, Host Memory
    // Buffer, Keep Alive Timer (fabrics only in Linux), Host Behavior Support.
    opcode == super::admin::OPC_SET_FEATURES
        && matches!(cdw10 as u8, 0x07 | 0x0c | 0x0d | 0x0f | 0x16)
}

/// [`io_cmd_unprivileged`] by the effects log of controller `instance` and
/// the caller's descriptor.
fn io_cmd_open(instance: u32, opcode: u8, ctx: &dyn IoctlContext) -> bool {
    let effects = super::io_command_effects_at(instance, opcode).unwrap_or(0);
    io_cmd_unprivileged(opcode, effects, ctx.writable())
}

/// Bytes an I/O command moves on a namespace of `lba_bytes` blocks, which
/// carry no metadata (see [`super::prp::NamespaceFormat::usable`]). `None`
/// for a command whose length is not known here.
pub(super) fn io_transfer_len(opcode: u8, cdw10: u32, cdw12: u32, lba_bytes: u32) -> Option<u64> {
    match opcode {
        // Flush, Write Uncorrectable, Write Zeroes, Verify.
        0x00 | 0x04 | 0x08 | 0x0c => Some(0),
        // Write, Read, Compare: NLB is 0-based.
        0x01 | 0x02 | 0x05 => Some((u64::from(cdw12 & 0xffff) + 1) * u64::from(lba_bytes)),
        // Dataset Management: a 0-based count of 16-byte ranges.
        0x09 => Some((u64::from(cdw10 & 0xff) + 1) * 16),
        // Reservation Register and Acquire: two keys. Release: one.
        0x0d | 0x11 => Some(16),
        0x15 => Some(8),
        // Reservation Report: a 0-based count of dwords.
        0x0e => Some((u64::from(cdw10) + 1) * 4),
        _ => None,
    }
}

/// Whether the caller may send `cmd`, to the namespace `cmd.nsid` if `io`,
/// else to the controller: `CAP_SYS_ADMIN`, or one of the commands open to
/// everyone who holds the descriptor.
///
/// Stricter than Linux: a caller without the capability must give a buffer of
/// exactly the length the command moves, because the controller goes by the
/// command alone, and a command whose length is not known needs the
/// capability. Returns the block size that length was worked out with, for
/// [`super::Controller::io_passthrough`] to compare; `None` if none was.
fn check_command(
    instance: u32,
    io: bool,
    cmd: &PassthruCmd,
    ctx: &dyn IoctlContext,
) -> Result<Option<u32>, FsError> {
    if !io && sets_driver_feature(cmd.opcode, cmd.cdw10) {
        return Err(FsError::PermissionDenied);
    }
    if ctx.capable(CAP_SYS_ADMIN) {
        return Ok(None);
    }
    let (expected, lba_bytes) = if io {
        if !io_cmd_open(instance, cmd.opcode, ctx) {
            return Err(FsError::PermissionDenied);
        }
        let lba_bytes = super::namespace_lba_bytes(instance, cmd.nsid).ok_or(FsError::NoDevice)?;
        let len = io_transfer_len(cmd.opcode, cmd.cdw10, cmd.cdw12, lba_bytes)
            .ok_or(FsError::PermissionDenied)?;
        (len, Some(lba_bytes))
    } else {
        if !admin_cmd_unprivileged(cmd.opcode, cmd.cdw10) {
            return Err(FsError::PermissionDenied);
        }
        // Every Identify page is 4 KiB.
        (4096, None)
    };
    let given = if cmd.addr == 0 { 0 } else { cmd.data_len };
    if u64::from(given) != expected {
        return Err(FsError::InvalidData);
    }
    Ok(lba_bytes)
}

// ── nvme_passthru_cmd decode ──────────────────────────────────────────

/// The fields of `struct nvme_passthru_cmd` / `nvme_passthru_cmd64` this
/// driver acts on. Field layout (uapi/linux/nvme_ioctl.h):
///
/// ```text
/// off  size  field
///   0   1    opcode
///   1   1    flags
///   2   2    rsvd1
///   4   4    nsid
///   8   4    cdw2
///  12   4    cdw3
///  16   8    metadata
///  24   8    addr          (host data buffer pointer)
///  32   4    metadata_len
///  36   4    data_len
///  40   4    cdw10 .. 60 cdw15
///  64   4    timeout_ms
///  68   4    result        (cmd) / 72 8 result (cmd64)
/// ```
#[derive(Copy, Clone, Debug, Default)]
struct PassthruCmd {
    opcode: u8,
    flags: u8,
    nsid: u32,
    addr: u64,
    data_len: u32,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
}

#[inline]
fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_u64(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

impl PassthruCmd {
    /// Parse from the raw little-endian ioctl struct bytes.
    fn parse(buf: &[u8]) -> Self {
        Self {
            opcode: buf[0],
            flags: buf[1],
            nsid: rd_u32(buf, 4),
            addr: rd_u64(buf, 24),
            data_len: rd_u32(buf, 36),
            cdw10: rd_u32(buf, 40),
            cdw11: rd_u32(buf, 44),
            cdw12: rd_u32(buf, 48),
            cdw13: rd_u32(buf, 52),
            cdw14: rd_u32(buf, 56),
            cdw15: rd_u32(buf, 60),
        }
    }

    /// Build the admin SQE carried by this passthrough request. PRP
    /// addresses are programmed by [`crate::Controller::admin_passthrough`]
    /// from the DMA buffer it allocates, so they are left zero here.
    fn to_sqe(self) -> AdminSqe {
        AdminSqe {
            opcode: self.opcode,
            nsid: self.nsid,
            cdw10: self.cdw10,
            cdw11: self.cdw11,
            cdw12: self.cdw12,
            cdw13: self.cdw13,
            cdw14: self.cdw14,
            cdw15: self.cdw15,
            ..Default::default()
        }
    }
}

/// Core passthrough handler shared by the 32- and 64-bit ioctl structs.
/// `struct_len` is the ioctl struct size and `result_off`/`result_u64`
/// describe where the completion result dword is written back.
fn do_passthru(
    instance: u32,
    ctx: &dyn IoctlContext,
    arg: u64,
    struct_len: usize,
    result_off: usize,
    result_u64: bool,
) -> Result<u64, FsError> {
    do_passthru_queue(instance, None, ctx, arg, struct_len, result_off, result_u64)
}

/// `opened_nsid`: `Some` routes to an I/O queue and takes commands to
/// the opened namespace only (Linux `nvme_ns_ioctl`,
/// `nvme_validate_passthru_nsid`); `None` is the controller handle's
/// admin queue.
fn do_passthru_queue(
    instance: u32,
    opened_nsid: Option<u32>,
    ctx: &dyn IoctlContext,
    arg: u64,
    struct_len: usize,
    result_off: usize,
    result_u64: bool,
) -> Result<u64, FsError> {
    // Pull the fixed-size command struct out of user memory.
    let mut raw = [0u8; PASSTHRU_CMD64_LEN];
    ctx.read(arg, &mut raw[..struct_len])?;
    let cmd = PassthruCmd::parse(&raw);
    if cmd.flags != 0 || opened_nsid.is_some_and(|nsid| cmd.nsid != nsid) {
        return Err(FsError::InvalidData);
    }
    let lba_bytes = check_command(instance, opened_nsid.is_some(), &cmd, ctx)?;

    if cmd.data_len > MAX_PASSTHRU_DATA {
        return Err(FsError::InvalidData);
    }

    // Data-transfer direction from the opcode's low two bits (NVMe Base
    // Spec §3.1.3.4): 0b01 host→controller, 0b10 controller→host, 0b11
    // bidirectional.
    let dir = cmd.opcode & 0x3;
    let to_dev = dir == 0b01 || dir == 0b11;
    let to_host = dir == 0b10 || dir == 0b11;

    // Stage the host transfer buffer. For a write (host→controller) fill
    // it from user memory first; for a read it is filled on return.
    let mut data: Vec<u8> = if cmd.data_len > 0 && cmd.addr != 0 {
        vec![0u8; cmd.data_len as usize]
    } else {
        Vec::new()
    };
    if to_dev && !data.is_empty() {
        ctx.read(cmd.addr, &mut data)?;
    }

    // Run the command. A nonzero NVMe status is reported back through the
    // ioctl return value, not as an error — smartctl inspects it.
    let sqe = cmd.to_sqe();
    let outcome = if opened_nsid.is_some() {
        super::io_passthrough_at(instance, &sqe, &mut data, lba_bytes)
    } else {
        super::admin_passthrough_at(instance, &sqe, &mut data)
    }
    .ok_or(FsError::NoDevice)?;
    let result = match outcome {
        Ok(r) => r,
        Err(_) => return Err(FsError::Io(narf_block::BlockError::IOError)),
    };

    // Controller→host: copy the device's reply back to the user buffer.
    if to_host && result.status == 0 && !data.is_empty() {
        ctx.write(cmd.addr, &data)?;
    }

    // Write the completion result dword back into the struct.
    if result_u64 {
        let bytes = (result.result as u64).to_le_bytes();
        ctx.write(arg + result_off as u64, &bytes)?;
    } else {
        let bytes = result.result.to_le_bytes();
        ctx.write(arg + result_off as u64, &bytes)?;
    }

    // Linux `nvme_submit_user_cmd` returns the NVMe status word (0 on
    // success) as the ioctl return value.
    Ok(result.status as u64)
}

// ── Char device ───────────────────────────────────────────────────────

/// `/dev/nvme<instance>` controller character device.
#[derive(Debug)]
pub struct NvmeCharDev {
    instance: u32,
}

impl NvmeCharDev {
    pub fn new(instance: u32) -> Self {
        Self { instance }
    }
}

impl FileOps for NvmeCharDev {
    // A controller char device has no byte stream: reads/writes are not
    // the interface (Linux returns -EINVAL). Report EOF / zero so a
    // stray read doesn't error spuriously.
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async { Ok(0) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            let n = buf.len();
            Box::pin(async move { Ok(n) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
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

    /// `st_rdev` for the controller node. Linux allocates the `nvme` char
    /// major dynamically; we use a stable major from the LOCAL/EXPERIMENTAL
    /// range (240) with the controller instance as the minor. smartctl
    /// keys off the path, not the exact dev_t.
    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        (u64::from(NVME_CHAR_MAJOR) << 8) | (self.instance as u64 & 0xFF)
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
            match cmd {
                // I/O passthrough on the controller handle is refused
                // (Linux: -ENOTTY; it is a namespace-handle ioctl).
                // `NvmeNsCharDev` routes it to an I/O queue; sending
                // it down the admin queue would run a different
                // command (Write 0x01 = Create I/O SQ there).
                NVME_IOCTL_IO_CMD | NVME_IOCTL_IO64_CMD => Err(FsError::Unsupported),
                NVME_IOCTL_ADMIN_CMD => do_passthru(
                    self.instance,
                    context,
                    arg,
                    PASSTHRU_CMD_LEN,
                    RESULT_OFF_32,
                    false,
                ),
                NVME_IOCTL_ADMIN64_CMD => do_passthru(
                    self.instance,
                    context,
                    arg,
                    PASSTHRU_CMD64_LEN,
                    RESULT_OFF_64,
                    true,
                ),
                // Linux `nvme_dev_ioctl` asks before it does any of
                // these.
                NVME_IOCTL_RESET | NVME_IOCTL_RESCAN | NVME_IOCTL_SUBSYS_RESET
                    if !context.capable(CAP_SYS_ADMIN) =>
                {
                    Err(FsError::PermissionDenied)
                }
                // Reset / rescan: run synchronously through the
                // identity-gated reset and namespace-rescan paths.
                NVME_IOCTL_RESET => super::reset_controller_at(self.instance)
                    .map(|()| 0)
                    .map_err(|_| FsError::Io(narf_block::BlockError::IOError)),
                NVME_IOCTL_RESCAN => super::rescan_controller_at(self.instance)
                    .map(|()| 0)
                    .map_err(|_| FsError::Io(narf_block::BlockError::IOError)),
                // SUBSYS_RESET: no fabrics subsystem to reset on
                // PCIe — refused, not silently aliased to RESET.
                NVME_IOCTL_SUBSYS_RESET => Err(FsError::Unsupported),
                // The controller handle has no single namespace id; Linux
                // answers NVME_IOCTL_ID with -ENOTTY here (it is a
                // per-namespace query). Fall through to the generic
                // unknown-ioctl path.
                _ => Err(FsError::Unsupported),
            }
        })
    }
}

/// `NVME_IOCTL_SUBMIT_IO`: `struct nvme_user_io` (48 bytes) —
/// opcode/flags/control/nblocks at 0/1/2/4, metadata 8, addr 16,
/// slba 24, dsmgmt 32, reftag 36, apptag 40, appmask 42. Linux
/// `nvme_submit_io` accepts Read/Write/Compare-shaped commands;
/// metadata buffers are refused (no metadata DMA path). Who may send
/// one follows the same rule as `NVME_IOCTL_IO_CMD`; the transfer
/// length follows from the block count.
fn do_submit_io(
    instance: u32,
    nsid: u32,
    ctx: &dyn IoctlContext,
    arg: u64,
) -> Result<u64, FsError> {
    let mut raw = [0u8; 48];
    ctx.read(arg, &mut raw)?;
    if raw[1] != 0 {
        return Err(FsError::InvalidData);
    }
    let opcode = raw[0];
    let control = u16::from_le_bytes([raw[2], raw[3]]);
    let nblocks = u16::from_le_bytes([raw[4], raw[5]]);
    let metadata = rd_u64(&raw, 8);
    let addr = rd_u64(&raw, 16);
    let slba = rd_u64(&raw, 24);
    if metadata != 0 {
        return Err(FsError::InvalidData);
    }
    // Read 0x02 / Write 0x01 / Compare 0x05 (Linux nvme_submit_io).
    if !matches!(opcode, 0x01 | 0x02 | 0x05) {
        return Err(FsError::InvalidData);
    }
    if !ctx.capable(CAP_SYS_ADMIN) && !io_cmd_open(instance, opcode, ctx) {
        return Err(FsError::PermissionDenied);
    }
    let lba_bytes = super::namespace_lba_bytes(instance, nsid).ok_or(FsError::NoDevice)?;
    let data_len = (u32::from(nblocks) + 1)
        .checked_mul(lba_bytes)
        .ok_or(FsError::InvalidData)?;
    if data_len > MAX_PASSTHRU_DATA || addr == 0 {
        return Err(FsError::InvalidData);
    }
    let mut data: Vec<u8> = vec![0u8; data_len as usize];
    if opcode != 0x02 {
        ctx.read(addr, &mut data)?;
    }
    let sqe = AdminSqe {
        opcode,
        nsid,
        cdw10: slba as u32,
        cdw11: (slba >> 32) as u32,
        cdw12: (u32::from(control) << 16) | u32::from(nblocks),
        cdw13: rd_u32(&raw, 32),
        cdw14: rd_u32(&raw, 36),
        cdw15: u32::from(u16::from_le_bytes([raw[40], raw[41]]))
            | (u32::from(u16::from_le_bytes([raw[42], raw[43]])) << 16),
        ..Default::default()
    };
    let outcome = super::io_passthrough_at(instance, &sqe, &mut data, Some(lba_bytes))
        .ok_or(FsError::NoDevice)?;
    let result = match outcome {
        Ok(r) => r,
        Err(_) => return Err(FsError::Io(narf_block::BlockError::IOError)),
    };
    if opcode == 0x02 && result.status == 0 {
        ctx.write(addr, &data)?;
    }
    Ok(result.status as u64)
}

/// Namespace handle (`/dev/nvme<C>n<N>` block fd): Linux
/// `nvme_ns_ioctl` — `NVME_IOCTL_ID` returns the namespace id,
/// IO_CMD/IO64/SUBMIT_IO run on an I/O queue, on this handle's
/// namespace only. Admin passthrough stays on the controller node.
#[derive(Debug)]
pub struct NvmeNsCharDev {
    instance: u32,
    nsid: u32,
}

impl NvmeNsCharDev {
    pub fn new(instance: u32, nsid: u32) -> Self {
        Self { instance, nsid }
    }
}

impl FileOps for NvmeNsCharDev {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async { Ok(0) }) };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            let n = buf.len();
            Box::pin(async move { Ok(n) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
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
            match cmd {
                NVME_IOCTL_ID => Ok(u64::from(self.nsid)),
                NVME_IOCTL_IO_CMD => do_passthru_queue(
                    self.instance,
                    Some(self.nsid),
                    context,
                    arg,
                    PASSTHRU_CMD_LEN,
                    RESULT_OFF_32,
                    false,
                ),
                NVME_IOCTL_IO64_CMD => do_passthru_queue(
                    self.instance,
                    Some(self.nsid),
                    context,
                    arg,
                    PASSTHRU_CMD64_LEN,
                    RESULT_OFF_64,
                    true,
                ),
                NVME_IOCTL_SUBMIT_IO => do_submit_io(self.instance, self.nsid, context, arg),
                _ => Err(FsError::Unsupported),
            }
        })
    }
}
