// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2008-2014, VMware, Inc. All Rights Reserved.
// Linux sources for this file:
// - drivers/scsi/vmw_pvscsi.h, drivers/scsi/vmw_pvscsi.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/vmw_pvscsi.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/vmw_pvscsi.c
// Modified 2026-12-22: layouts rewritten as Rust encoders and offsets for NARF.
// Linux kernel credits: see LICENSES.md.

//! PVSCSI register, command and ring layouts. Everything is little-endian
//! and shared with the device; this module only encodes and decodes.

use narf_block::scsi as t10;
use narf_drivers_storage_core::scsi_cmd::{DataDir, HostStatus, ScsiCmd, ScsiResult};

pub const PAGE: usize = 4096;

// ── registers ─────────────────────────────────────────────────────

pub const REG_COMMAND: u64 = 0x0;
pub const REG_COMMAND_DATA: u64 = 0x4;
pub const REG_COMMAND_STATUS: u64 = 0x8;
pub const REG_INTR_STATUS: u64 = 0x100C;
pub const REG_INTR_MASK: u64 = 0x2010;
pub const REG_KICK_NON_RW_IO: u64 = 0x3014;
pub const REG_KICK_RW_IO: u64 = 0x4018;
/// `PVSCSI_MEM_SPACE_SIZE`: the BAR is at least this large.
pub const MEM_SPACE_SIZE: u64 = 8 * PAGE as u64;

pub const CMD_ADAPTER_RESET: u32 = 1;
pub const CMD_SETUP_RINGS: u32 = 3;
pub const CMD_RESET_BUS: u32 = 4;
pub const CMD_RESET_DEVICE: u32 = 5;
pub const CMD_ABORT_CMD: u32 = 6;
pub const CMD_CONFIG: u32 = 7;
pub const CMD_SETUP_MSG_RING: u32 = 8;
pub const CMD_SETUP_REQCALLTHRESHOLD: u32 = 10;

pub const INTR_CMPL_MASK: u32 = 0b0011;
pub const INTR_MSG_MASK: u32 = 0b1100;
pub const INTR_ALL_SUPPORTED: u32 = 0b1111;

// ── rings ─────────────────────────────────────────────────────────

/// Word offsets in the rings-state page.
pub mod state {
    pub const REQ_PROD: usize = 0;
    pub const REQ_CONS: usize = 1;
    pub const REQ_LOG2: usize = 2;
    pub const CMP_PROD: usize = 3;
    pub const CMP_CONS: usize = 4;
    pub const CMP_LOG2: usize = 5;
    pub const REQ_CALL_THRESHOLD: usize = 6;
    // 100 bytes of padding keep the message ring off that cache line.
    pub const MSG_PROD: usize = 32;
    pub const MSG_CONS: usize = 33;
    pub const MSG_LOG2: usize = 34;
}

pub const REQ_DESC_BYTES: usize = 128;
pub const CMP_DESC_BYTES: usize = 32;
pub const MSG_DESC_BYTES: usize = 128;
pub const SG_ELEM_BYTES: usize = 16;
pub const REQS_PER_PAGE: usize = PAGE / REQ_DESC_BYTES;
/// `PVSCSI_MAX_NUM_SG_ENTRIES_PER_SEGMENT`.
pub const MAX_SG: usize = 128;
/// `PVSCSI_SETUP_RINGS_MAX_NUM_PAGES`.
pub const MAX_RING_PAGES: usize = 32;
/// `PVSCSI_DEFAULT_NUM_PAGES_PER_RING`.
pub const DEFAULT_RING_PAGES: usize = 8;
/// `PVSCSI_DEFAULT_NUM_PAGES_MSG_RING`.
pub const MSG_RING_PAGES: usize = 1;

pub const FLAG_SG_LIST: u32 = 1 << 0;
pub const FLAG_DIR_NONE: u32 = 1 << 2;
pub const FLAG_DIR_TOHOST: u32 = 1 << 3;
pub const FLAG_DIR_TODEVICE: u32 = 1 << 4;

const SIMPLE_QUEUE_TAG: u8 = 0x20;

/// Encode a request descriptor. `data`: the buffer, or the SG table when
/// `sg`; `context` comes back in the completion.
pub fn encode_req(
    c: &ScsiCmd,
    context: u64,
    data: u64,
    sg: bool,
    sense: (u64, u32),
    vcpu: u16,
) -> [u8; REQ_DESC_BYTES] {
    let mut d = [0u8; REQ_DESC_BYTES];
    let mut flags = match c.dir {
        DataDir::None => FLAG_DIR_NONE,
        DataDir::In => FLAG_DIR_TOHOST,
        DataDir::Out => FLAG_DIR_TODEVICE,
    };
    if sg {
        flags |= FLAG_SG_LIST;
    }
    d[0..8].copy_from_slice(&context.to_le_bytes());
    d[8..16].copy_from_slice(&data.to_le_bytes());
    d[16..24].copy_from_slice(&c.data_len().to_le_bytes());
    d[24..32].copy_from_slice(&sense.0.to_le_bytes());
    d[32..36].copy_from_slice(&sense.1.to_le_bytes());
    d[36..40].copy_from_slice(&flags.to_le_bytes());
    d[40..56].copy_from_slice(&c.cdb);
    d[56] = c.cdb_len;
    // Eight-byte LUN; single-level addressing puts the number in byte 1.
    d[57 + 1] = c.lun;
    d[65] = SIMPLE_QUEUE_TAG;
    // d[66], the bus, is always 0.
    d[67] = c.target as u8;
    d[68..70].copy_from_slice(&vcpu.to_le_bytes());
    d
}

/// Encode one scatter-gather element.
pub fn encode_sg(addr: u64, len: u32) -> [u8; SG_ELEM_BYTES] {
    let mut e = [0u8; SG_ELEM_BYTES];
    e[0..8].copy_from_slice(&addr.to_le_bytes());
    e[8..12].copy_from_slice(&len.to_le_bytes());
    e
}

/// A completion descriptor.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Completion {
    pub context: u64,
    pub data_len: u64,
    pub sense_len: u32,
    pub host_status: u16,
    pub scsi_status: u16,
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

pub fn decode_cmp(d: &[u8; CMP_DESC_BYTES]) -> Completion {
    Completion {
        context: u64::from(le32(d, 0)) | u64::from(le32(d, 4)) << 32,
        data_len: u64::from(le32(d, 8)) | u64::from(le32(d, 12)) << 32,
        sense_len: le32(d, 16),
        host_status: le32(d, 20) as u16,
        scsi_status: (le32(d, 20) >> 16) as u16,
    }
}

/// A device hot-plug message.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Added { target: u32, lun: u8 },
    Removed { target: u32, lun: u8 },
    Unknown(u32),
}

pub fn decode_msg(d: &[u8; MSG_DESC_BYTES]) -> Message {
    let target = le32(d, 8);
    let lun = d[12 + 1];
    match le32(d, 0) {
        0 => Message::Added { target, lun },
        1 => Message::Removed { target, lun },
        t => Message::Unknown(t),
    }
}

/// `SETUP_RINGS` payload; each ring is `pages` physically contiguous pages.
pub fn setup_rings_words(state: u64, req: u64, cmp: u64, pages: usize) -> [u32; 132] {
    let mut w = [0u32; 132];
    w[0] = pages as u32;
    w[1] = pages as u32;
    put_ppn(&mut w, 2, state, 0);
    for i in 0..pages.min(MAX_RING_PAGES) {
        put_ppn(&mut w, 4 + 2 * i, req, i);
        put_ppn(&mut w, 4 + 2 * (MAX_RING_PAGES + i), cmp, i);
    }
    w
}

/// `SETUP_MSG_RING` payload.
pub fn setup_msg_ring_words(ring: u64, pages: usize) -> [u32; 34] {
    let mut w = [0u32; 34];
    w[0] = pages as u32;
    for i in 0..pages.min(16) {
        put_ppn(&mut w, 2 + 2 * i, ring, i);
    }
    w
}

fn put_ppn(w: &mut [u32], at: usize, base: u64, page: usize) {
    let ppn = (base >> 12) + page as u64;
    w[at] = ppn as u32;
    w[at + 1] = (ppn >> 32) as u32;
}

/// `ABORT_CMD` payload.
pub fn abort_words(context: u64, target: u32) -> [u32; 4] {
    [context as u32, (context >> 32) as u32, target, 0]
}

/// `RESET_DEVICE` payload (LUN 0).
pub fn reset_device_words(target: u32) -> [u32; 3] {
    [target, 0, 0]
}

/// `CONFIG` payload asking for the controller page.
pub fn config_controller_words(page: u64) -> [u32; 6] {
    const PAGE_CONTROLLER: u32 = 0x1958;
    const CONTROLLER_ADDRESS: u32 = 0x2120;
    [
        page as u32,
        (page >> 32) as u32,
        // configPageAddress: the address type sits in the high word.
        0,
        CONTROLLER_ADDRESS,
        PAGE_CONTROLLER,
        0,
    ]
}

/// Offsets in the controller config page.
pub const CONFIG_HOST_STATUS: usize = 6;
pub const CONFIG_SCSI_STATUS: usize = 8;
pub const CONFIG_NUM_PHYS: usize = 472;

// ── completion status ─────────────────────────────────────────────

pub const BTSTAT_SUCCESS: u16 = 0x00;
pub const BTSTAT_LINKED_COMPLETED: u16 = 0x0A;
pub const BTSTAT_LINKED_COMPLETED_WITH_FLAG: u16 = 0x0B;
pub const BTSTAT_DATA_UNDERRUN: u16 = 0x0C;
pub const BTSTAT_SELTIMEO: u16 = 0x11;
pub const BTSTAT_DATARUN: u16 = 0x12;
pub const BTSTAT_INVPARAM: u16 = 0x1A;
pub const BTSTAT_SENTRST: u16 = 0x22;
pub const BTSTAT_RECVRST: u16 = 0x23;
pub const BTSTAT_BUSRESET: u16 = 0x25;
pub const BTSTAT_ABORTQUEUE: u16 = 0x26;

/// `SAM_STAT_COMMAND_TERMINATED`, obsolete in SAM-3.
const SDSTAT_TERMINATED: u8 = 0x22;

/// What completion `e` of a command that asked for `data_len` bytes means
/// (`pvscsi_complete_request`). `rw`: it was a medium READ or WRITE;
/// `sense`: the command's sense buffer.
pub fn result_of(e: &Completion, data_len: u64, rw: bool, sense: &[u8]) -> ScsiResult {
    let status = e.scsi_status as u8;
    let short = |got: u64| data_len.saturating_sub(got).min(u64::from(u32::MAX)) as u32;
    let linked = matches!(
        e.host_status,
        BTSTAT_SUCCESS | BTSTAT_LINKED_COMPLETED | BTSTAT_LINKED_COMPLETED_WITH_FLAG
    );
    if status != t10::STATUS_GOOD && linked {
        if status == SDSTAT_TERMINATED {
            return ScsiResult::host(HostStatus::Reset);
        }
        return if status == t10::STATUS_CHECK_CONDITION {
            // The device leaves stale bytes in the buffer otherwise.
            ScsiResult::check(0, sense)
        } else {
            ScsiResult {
                status,
                ..ScsiResult::host(HostStatus::Ok)
            }
        };
    }
    // A zero length with data does occur; it says nothing.
    let resid = if e.data_len == 0 {
        0
    } else {
        short(e.data_len)
    };
    // A command that failed short of its data. (Linux says `DID_ERROR`, and
    // leaves the sense data for `SG_IO` to find.)
    if status == t10::STATUS_CHECK_CONDITION
        && matches!(e.host_status, BTSTAT_DATARUN | BTSTAT_DATA_UNDERRUN)
    {
        return ScsiResult::check(short(e.data_len), sense);
    }
    let host = match e.host_status {
        _ if linked => HostStatus::Ok,
        // A reply shorter than the buffer (INQUIRY, MODE SENSE) is how those
        // commands work; the reply carries its own length. QEMU reports one
        // as an overrun with no byte count. On a medium transfer it is an
        // error.
        BTSTAT_DATARUN | BTSTAT_DATA_UNDERRUN if !rw && status == t10::STATUS_GOOD => {
            HostStatus::Ok
        }
        // What the emulations return for an address with no device.
        BTSTAT_SELTIMEO => HostStatus::NoConnect,
        BTSTAT_SENTRST | BTSTAT_RECVRST | BTSTAT_BUSRESET => HostStatus::Reset,
        BTSTAT_ABORTQUEUE => HostStatus::BusBusy,
        _ => HostStatus::Error,
    };
    if host == HostStatus::Ok {
        ScsiResult {
            status,
            resid,
            ..ScsiResult::host(host)
        }
    } else {
        ScsiResult::host(host)
    }
}
