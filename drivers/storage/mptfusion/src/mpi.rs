// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 1999-2008 LSI Corporation
// Linux sources for this file:
// - drivers/message/fusion/lsi/mpi.h, mpi_ioc.h, mpi_init.h, mpi_cnfg.h,
//   mpi_raid.h, mpi_sas.h, mpi_log_sas.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/lsi/mpi.h
// - drivers/message/fusion/mptscsih.c (mptscsih_AddSGE, mptscsih_io_done) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptscsih.c
// - drivers/message/fusion/mptbase.c (mpt_add_sge*, GetIocFacts) (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptbase.c
// Modified 2026-12-24: rewritten in Rust for NARF as pure encoders and
// decoders over byte frames.
// Linux kernel credits: see LICENSES.md.

//! The Message Passing Interface, version 1: registers, message frames,
//! scatter lists and what replies mean. Nothing here touches the hardware.

use narf_block::scsi as t10;
use narf_drivers_storage_core::scsi_cmd::{is_rw, HostStatus, ScsiResult};
use narf_io::sg::Segment;

/// Register offsets (`SYSIF_REGS`).
pub mod reg {
    pub const DOORBELL: u64 = 0x00;
    pub const WRITE_SEQUENCE: u64 = 0x04;
    pub const DIAGNOSTIC: u64 = 0x08;
    pub const DIAG_RW_DATA: u64 = 0x10;
    pub const DIAG_RW_ADDRESS: u64 = 0x14;
    pub const INT_STATUS: u64 = 0x30;
    pub const INT_MASK: u64 = 0x34;
    pub const REQUEST_FIFO: u64 = 0x40;
    pub const REPLY_FIFO: u64 = 0x44;
    pub const REQUEST_HI_PRI_FIFO: u64 = 0x48;
    /// Only on the SAS1078.
    pub const RESET_1078: u64 = 0x10FC;
    /// All of the above but the last.
    pub const SPACE: u64 = 0x4C;
}

/// Doorbell bits.
pub mod db {
    pub const STATE: u32 = 0xF000_0000;
    pub const RESET: u32 = 0;
    pub const READY: u32 = 0x1000_0000;
    pub const OPERATIONAL: u32 = 0x2000_0000;
    pub const FAULT: u32 = 0x4000_0000;
    /// A handshake is under way.
    pub const ACTIVE: u32 = 0x0800_0000;
    pub const WHO_INIT: u32 = 0x0700_0000;
    pub const WHO_INIT_SHIFT: u32 = 24;
    pub const DATA: u32 = 0xFFFF;
    pub const FUNCTION_SHIFT: u32 = 24;
    pub const DWORDS_SHIFT: u32 = 16;
}

/// Interrupt status and mask bits.
pub mod int {
    /// The IOC has not taken the last doorbell yet.
    pub const IOP_DOORBELL: u32 = 1 << 31;
    pub const DOORBELL: u32 = 1;
    /// Masks doorbell interrupts, leaving those of replies.
    pub const MASK_DOORBELL: u32 = 1;
    pub const MASK_ALL: u32 = u32::MAX;
}

/// Diagnostic register bits.
pub mod diag {
    pub const CLEAR_FLASH_BAD_SIG: u32 = 0x400;
    pub const PREVENT_IOC_BOOT: u32 = 0x200;
    /// Writes to this register take effect.
    pub const WRITE_ENABLED: u32 = 0x80;
    pub const FLASH_BAD_SIG: u32 = 0x40;
    pub const RESET_HISTORY: u32 = 0x20;
    pub const RW_ENABLE: u32 = 0x10;
    pub const RESET_ADAPTER: u32 = 0x04;
    pub const DISABLE_ARM: u32 = 0x02;
    /// What makes the diagnostic register writable.
    pub const KEYS: [u32; 5] = [0x04, 0x0B, 0x02, 0x07, 0x0D];
}

/// Message functions.
pub mod func {
    pub const SCSI_IO: u8 = 0x00;
    pub const SCSI_TASK_MGMT: u8 = 0x01;
    pub const IOC_INIT: u8 = 0x02;
    pub const IOC_FACTS: u8 = 0x03;
    pub const CONFIG: u8 = 0x04;
    pub const PORT_FACTS: u8 = 0x05;
    pub const PORT_ENABLE: u8 = 0x06;
    pub const EVENT_NOTIFICATION: u8 = 0x07;
    pub const EVENT_ACK: u8 = 0x08;
    pub const FW_UPLOAD: u8 = 0x12;
    pub const RAID_ACTION: u8 = 0x15;
    pub const RAID_SCSI_IO: u8 = 0x16;
    pub const SAS_IO_UNIT_CONTROL: u8 = 0x1B;
    // Doorbell functions.
    pub const MESSAGE_UNIT_RESET: u8 = 0x40;
    pub const IO_UNIT_RESET: u8 = 0x41;
    pub const HANDSHAKE: u8 = 0x42;
}

/// `IOCStatus` values.
pub mod status {
    pub const MASK: u16 = 0x7FFF;
    pub const LOG_INFO: u16 = 0x8000;
    pub const SUCCESS: u16 = 0x0000;
    pub const BUSY: u16 = 0x0002;
    pub const INSUFFICIENT_RESOURCES: u16 = 0x0006;
    pub const CONFIG_INVALID_PAGE: u16 = 0x0022;
    pub const RECOVERED_ERROR: u16 = 0x0040;
    pub const INVALID_BUS: u16 = 0x0041;
    pub const INVALID_TARGETID: u16 = 0x0042;
    pub const DEVICE_NOT_THERE: u16 = 0x0043;
    pub const DATA_OVERRUN: u16 = 0x0044;
    pub const DATA_UNDERRUN: u16 = 0x0045;
    pub const PROTOCOL_ERROR: u16 = 0x0047;
    pub const TASK_TERMINATED: u16 = 0x0048;
    pub const RESIDUAL_MISMATCH: u16 = 0x0049;
    pub const IOC_TERMINATED: u16 = 0x004B;
    pub const EXT_TERMINATED: u16 = 0x004C;
}

/// Task management types.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Task {
    Abort = 1,
    AbortSet = 2,
    TargetReset = 3,
    BusReset = 4,
    LunReset = 5,
    Query = 7,
}

/// Asynchronous events.
pub mod event {
    pub const EVENT_CHANGE: u8 = 0x0A;
    pub const INTEGRATED_RAID: u8 = 0x0B;
    pub const QUEUE_FULL: u8 = 0x0E;
    pub const SAS_DEVICE_STATUS: u8 = 0x0F;
    pub const PERSISTENT_TABLE_FULL: u8 = 0x11;
    pub const SAS_PHY_LINK_STATUS: u8 = 0x12;
    pub const IR2: u8 = 0x15;
    pub const SAS_DISCOVERY: u8 = 0x16;
    pub const SAS_BROADCAST: u8 = 0x17;
    pub const SAS_EXPANDER_STATUS: u8 = 0x1B;
}

/// Our request frames: the largest the driver uses, whatever the IOC takes.
pub const FRAME: usize = 128;
/// Reply frames, a multiple of eight.
pub const REPLY_FRAME: usize = 80;
/// Autosense space per command.
pub const SENSE: usize = 64;
/// Where a SCSI request's scatter list starts.
pub const SGL: usize = 48;
/// Segments of one command at most (Linux `CONFIG_FUSION_MAX_SGE`).
pub const MAX_SG: usize = 128;

pub const VERSION_1_1: u16 = 0x0101;
pub const VERSION_1_2: u16 = 0x0102;
pub const VERSION_1_5: u16 = 0x0105;
/// `HeaderVersion` this driver was written against.
const HEADER_VERSION: u16 = 0x1300;

const WHO_INIT_HOST_DRIVER: u8 = 4;
/// `WhoInit` of an IOC some other PCI device runs.
pub const WHO_INIT_PCI_PEER: u32 = 3;

// ── byte access ───────────────────────────────────────────────────

/// Little-endian fields of a message or page. What lies past its end reads
/// zero, as the fields do that an older firmware does not know.
pub trait Fields {
    fn at<const N: usize>(&self, off: usize) -> [u8; N];
    fn byte(&self, off: usize) -> u8 {
        u8::from_le_bytes(self.at(off))
    }
    fn half(&self, off: usize) -> u16 {
        u16::from_le_bytes(self.at(off))
    }
    fn word(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.at(off))
    }
    fn long(&self, off: usize) -> u64 {
        u64::from_le_bytes(self.at(off))
    }
}

impl Fields for [u8] {
    fn at<const N: usize>(&self, off: usize) -> [u8; N] {
        let mut v = [0; N];
        for (to, from) in v.iter_mut().zip(self.iter().skip(off)) {
            *to = *from;
        }
        v
    }
}

/// A request under construction.
#[derive(Copy, Clone, Debug)]
pub struct Request {
    bytes: [u8; FRAME],
    len: usize,
}

impl Request {
    /// A zeroed message of `len` bytes.
    pub fn new(function: u8, len: usize) -> Self {
        Self {
            bytes: [0; FRAME],
            len,
        }
        .byte(3, function)
    }
    pub fn copy(mut self, off: usize, b: &[u8]) -> Self {
        self.bytes[off..off + b.len()].copy_from_slice(b);
        self
    }
    pub fn byte(self, off: usize, v: u8) -> Self {
        self.copy(off, &[v])
    }
    pub fn half(self, off: usize, v: u16) -> Self {
        self.copy(off, &v.to_le_bytes())
    }
    pub fn word(self, off: usize, v: u32) -> Self {
        self.copy(off, &v.to_le_bytes())
    }
    pub fn context(self, c: Context) -> Self {
        self.word(8, c.encode())
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// A reply, by handshake or from the reply queue.
#[derive(Copy, Clone, Debug)]
pub struct Reply(pub [u8; FRAME]);

impl Reply {
    pub const EMPTY: Self = Self([0; FRAME]);
    pub fn function(&self) -> u8 {
        self.0.byte(3)
    }
    pub fn msg_flags(&self) -> u8 {
        self.0.byte(7)
    }
    /// Dwords in the message.
    pub fn msg_length(&self) -> u8 {
        self.0.byte(2)
    }
    pub fn context(&self) -> Option<Context> {
        Context::decode(self.0.word(8))
    }
    /// `IOCStatus` without its flag.
    pub fn status(&self) -> u16 {
        self.0.half(14) & status::MASK
    }
    pub fn ok(&self) -> bool {
        self.status() == status::SUCCESS
    }
    /// `IOCLogInfo`, if the IOC gave any.
    pub fn log_info(&self) -> Option<u32> {
        (self.0.half(14) & status::LOG_INFO != 0).then(|| self.0.word(16))
    }
}

/// Whose request a reply answers: the upper half of `MsgContext`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Scsi = 1,
    /// Configuration, control, and the event stream.
    Base = 2,
    Task = 3,
    EventAck = 4,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub kind: Kind,
    pub index: u16,
}

impl Context {
    pub fn encode(self) -> u32 {
        u32::from(self.kind as u8) << 16 | u32::from(self.index)
    }
    pub fn decode(v: u32) -> Option<Self> {
        let kind = match v >> 16 {
            1 => Kind::Scsi,
            2 => Kind::Base,
            3 => Kind::Task,
            4 => Kind::EventAck,
            _ => return None,
        };
        Some(Self {
            kind,
            index: v as u16,
        })
    }
}

// ── scatter lists ─────────────────────────────────────────────────

/// Scatter element flags, in the byte above the 24-bit length.
mod sge {
    pub const END_OF_LIST: u8 = 0x01;
    pub const ADDRESS_64: u8 = 0x02;
    /// Memory to device.
    pub const OUT: u8 = 0x04;
    pub const LOCAL_ADDRESS: u8 = 0x08;
    pub const SIMPLE: u8 = 0x10;
    pub const CHAIN: u8 = 0x30;
    pub const END_OF_BUFFER: u8 = 0x40;
    pub const LAST_ELEMENT: u8 = 0x80;
    /// The only element of a list.
    pub const SINGLE: u8 = SIMPLE | LAST_ELEMENT | END_OF_BUFFER | END_OF_LIST;
}

/// How this adapter wants addresses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SgeFormat {
    /// Elements carry 64-bit addresses.
    pub wide: bool,
    /// SAS1078: memory from 36 to 40 GiB needs another way of addressing.
    pub errata_36g: bool,
}

/// One encoded element and its length.
#[derive(Copy, Clone, Debug)]
pub struct Element {
    bytes: [u8; 12],
    len: usize,
}

impl Element {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Where elements go: the frame, `None` for the request itself, the offset
/// into it, and the bytes.
pub type PutElement<'a> = dyn FnMut(Option<usize>, usize, &[u8]) + 'a;

impl SgeFormat {
    /// Bytes per element.
    pub fn size(self) -> usize {
        if self.wide {
            12
        } else {
            8
        }
    }

    fn element(self, head: [u8; 4], addr: u64) -> Element {
        let mut bytes = [0; 12];
        bytes[..4].copy_from_slice(&head);
        bytes[4..].copy_from_slice(&addr.to_le_bytes());
        Element {
            bytes,
            len: self.size(),
        }
    }

    fn simple(self, mut flags: u8, len: u32, mut addr: u64) -> Element {
        flags |= sge::SIMPLE;
        if self.wide {
            flags |= sge::ADDRESS_64;
            if self.errata_36g && addr.wrapping_add(u64::from(len)) >> 32 == 9 {
                flags |= sge::LOCAL_ADDRESS;
                addr |= 1 << 63;
            }
        }
        let [a, b, c, _] = len.to_le_bytes();
        self.element([a, b, c, flags], addr)
    }

    /// A list of one element; `out`: the device reads it.
    pub fn single(self, out: bool, len: u32, addr: u64) -> Element {
        let dir = if out { sge::OUT } else { 0 };
        self.simple(sge::SINGLE | dir, len, addr)
    }

    /// The list of a command without data.
    pub fn none(self) -> Element {
        self.simple(sge::SINGLE, 0, u64::MAX)
    }

    /// The host page buffer in an IOC init: no list, so no end of one.
    pub fn host_pages(self, len: u32, addr: u64) -> Element {
        self.simple(sge::OUT | sge::END_OF_BUFFER, len, addr)
    }

    fn chain(self, len: usize, next: usize, addr: u64) -> Element {
        let mut flags = sge::CHAIN;
        if self.wide {
            flags |= sge::ADDRESS_64;
        }
        let [a, b] = (len as u16).to_le_bytes();
        self.element([a, b, (next / 4) as u8, flags], addr)
    }

    /// Segments one command can carry in frames of `req_sz` bytes, chained
    /// at most `depth` deep (`mptspi_probe`).
    pub fn max_segments(self, req_sz: usize, depth: u8) -> usize {
        let scale = req_sz / self.size();
        let first = (req_sz - SGL) / self.size() - 1;
        let chained = (scale - 1) * usize::from(depth).saturating_sub(1) + scale;
        (first + chained).min(MAX_SG)
    }

    /// Chain frames that `segments` need beyond the request.
    pub fn chain_frames(self, req_sz: usize, segments: usize) -> usize {
        let first = (req_sz - SGL) / self.size();
        if segments <= first {
            return 0;
        }
        let per = req_sz / self.size();
        let left = segments - (first - 1);
        // Every frame but the last gives one element to the chain.
        1 + left.saturating_sub(per).div_ceil(per - 1)
    }

    /// Lay the elements for `segs` out over the request (`put(None, ..)`)
    /// and its chain frames, numbered from zero and lying `req_sz` apart from
    /// bus address `chains` on (`mptscsih_AddSGE`). Returns `ChainOffset` and
    /// how many bytes of the request are in use before any chain element.
    pub fn lay_out(
        self,
        req_sz: usize,
        out: bool,
        segs: &[Segment],
        chains: u64,
        put: &mut PutElement<'_>,
    ) -> (u8, usize) {
        if segs.is_empty() {
            put(None, SGL, self.none().as_bytes());
            return (0, SGL + self.size());
        }
        let dir = if out { sge::OUT } else { 0 };
        let size = self.size();
        let per = req_sz / size;
        let (mut left, mut off, mut frame) = (segs, SGL, None);
        let mut head = None;
        loop {
            let slots = (req_sz - off) / size;
            let last = left.len() <= slots;
            let n = if last { left.len() } else { slots - 1 };
            for (i, s) in left[..n].iter().enumerate() {
                let mut flags = dir;
                if i + 1 == n {
                    flags |= sge::LAST_ELEMENT;
                    if last {
                        flags |= sge::END_OF_BUFFER | sge::END_OF_LIST;
                    }
                }
                put(frame, off, self.simple(flags, s.len, s.dma).as_bytes());
                off += size;
            }
            left = &left[n..];
            if last {
                return head.unwrap_or((0, off));
            }
            let next = frame.map_or(0, |f| f + 1);
            let (len, more) = if left.len() <= per {
                (left.len() * size, 0)
            } else {
                (per * size, (per - 1) * size)
            };
            let addr = chains + (next * req_sz) as u64;
            put(frame, off, self.chain(len, more, addr).as_bytes());
            head = head.or(Some(((off / 4) as u8, off)));
            frame = Some(next);
            off = 0;
        }
    }
}

// ── bring-up ──────────────────────────────────────────────────────

/// What the IOC says about itself.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub msg_version: u16,
    pub header_version: u16,
    /// The table of persistent SAS addresses is full.
    pub persistent_table_full: bool,
    pub max_chain_depth: u8,
    /// Dwords per request block.
    pub block_size: u8,
    /// Its firmware has to be loaded by the host after a reset.
    pub download_boot: bool,
    pub host_pages_persistent: bool,
    pub reply_queue_depth: u16,
    /// Dwords.
    pub request_frame: u16,
    pub product: u16,
    pub credits: u16,
    pub ports: u8,
    pub events_on: bool,
    pub fw_image: u32,
    pub fw_version: u32,
    /// There is a queue for task management that nothing holds up.
    pub hi_pri_queue: bool,
    /// The host page buffer it wants, or has.
    pub host_pages: [u8; 12],
}

impl Facts {
    /// `None` for a reply too short to tell what the driver has to know.
    pub fn parse(r: &Reply) -> Option<Self> {
        let b = &r.0[..];
        if r.msg_length() <= 26 / 4 || b.half(26) == 0 || b.byte(22) == 0 {
            return None;
        }
        let msg_version = b.half(0);
        let has_image = msg_version >= VERSION_1_1 && usize::from(r.msg_length()) >= (48 + 7) / 4;
        let fw_version = if msg_version < VERSION_1_2 {
            // Major and minor in four bits each, then the unit in eight.
            let old = u32::from(b.half(28));
            (old << 12) & 0xFF00_0000 | (old << 8) & 0x000F_FF00
        } else {
            b.word(56)
        };
        Some(Self {
            msg_version,
            header_version: b.half(4),
            persistent_table_full: b.half(12) & 8 != 0,
            max_chain_depth: b.byte(20),
            block_size: b.byte(22),
            download_boot: b.byte(23) & 1 != 0,
            host_pages_persistent: b.byte(23) & 4 != 0,
            reply_queue_depth: b.half(24),
            request_frame: b.half(26),
            product: b.half(30),
            credits: b.half(36),
            ports: b.byte(38),
            events_on: b.byte(39) != 0,
            fw_image: if has_image {
                b.word(48).next_multiple_of(4)
            } else {
                0
            },
            fw_version,
            hi_pri_queue: msg_version >= VERSION_1_5 && b.word(52) & 1 != 0,
            host_pages: b.at(64),
        })
    }

    /// Integrated RAID firmware.
    pub fn is_raid(&self) -> bool {
        self.product & 0x0F00 > 0x0300
    }

    /// How the size of a request that uses `used` bytes is told to the
    /// request queue, in the low bits of the frame's address.
    pub fn request_blocks(&self, used: usize) -> u32 {
        let shift = 1 + u8::BITS - self.block_size.leading_zeros();
        (((used - 1) >> shift) as u32 + 1) & 3
    }

    /// The same for a request that names no size.
    pub fn default_blocks(&self) -> u32 {
        (63 / (u32::from(self.block_size) * 4) + 1) & 3
    }

    /// Firmware version, dotted.
    pub fn version(&self) -> [u8; 4] {
        self.fw_version.to_be_bytes()
    }
}

/// What the IOC says about a port.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PortFacts {
    pub max_devices: u16,
    /// Our SCSI id; on SAS the number of targets instead.
    pub scsi_id: u16,
    /// It can send commands, not only receive them.
    pub initiator: bool,
}

impl PortFacts {
    pub fn parse(r: &Reply) -> Self {
        let b = &r.0[..];
        Self {
            max_devices: b.half(22),
            scsi_id: b.half(24),
            initiator: b.half(26) & 8 != 0,
        }
    }
}

/// Addresses and sizes of an IOC init.
#[derive(Copy, Clone, Debug)]
pub struct Init {
    /// 256 is sent as zero.
    pub max_devices: u16,
    pub max_buses: u16,
    /// Upper halves of all frame and sense addresses.
    pub high: u32,
    pub host_pages: [u8; 12],
    pub msg_version: u16,
}

pub fn ioc_init(i: &Init) -> Request {
    let r = Request::new(func::IOC_INIT, 44)
        .byte(0, WHO_INIT_HOST_DRIVER)
        .byte(5, i.max_devices as u8)
        .byte(6, i.max_buses as u8)
        .half(12, REPLY_FRAME as u16)
        .word(16, i.high)
        .word(20, i.high);
    if i.msg_version < VERSION_1_5 {
        return r;
    }
    r.copy(28, &i.host_pages)
        .half(40, VERSION_1_5)
        .half(42, HEADER_VERSION)
}

pub fn port_request(function: u8, port: u8) -> Request {
    Request::new(function, 12).byte(6, port)
}

pub fn event_notification(on: bool) -> Request {
    Request::new(func::EVENT_NOTIFICATION, 12)
        .byte(0, on.into())
        .context(Context {
            kind: Kind::Base,
            index: 0,
        })
}

/// Have the IOC copy its firmware into `len` bytes at `addr`.
pub fn fw_upload(fmt: SgeFormat, len: u32, addr: u64) -> Request {
    // ImageType 0: the firmware in IOC memory. A transaction element with
    // the offset and size, then the buffer.
    Request::new(func::FW_UPLOAD, 28 + fmt.size())
        .byte(12 + 2, 12)
        .word(12 + 12, len)
        .copy(28, fmt.single(false, len, addr).as_bytes())
}

/// Where parts of a firmware image go. All in its little-endian header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FwImage {
    pub len: u32,
    pub next: u32,
    pub load_addr: u32,
}

impl FwImage {
    /// The main image, at the start.
    pub fn main(b: &[u8]) -> Self {
        Self {
            len: b.word(0x2C),
            next: b.word(0x30),
            load_addr: b.word(0x34),
        }
    }
    /// An extended image, at the start of `b`.
    pub fn extended(b: &[u8]) -> Self {
        Self {
            len: b.word(0x08),
            next: b.word(0x0C),
            load_addr: b.word(0x10),
        }
    }
    /// `IopResetRegAddr` and `IopResetVectorValue` of the main header.
    pub fn reset_vector(b: &[u8]) -> (u32, u32) {
        (b.word(0x3C), b.word(0x38))
    }
}

// ── SCSI I/O ──────────────────────────────────────────────────────

/// `Control` bits of a SCSI request.
pub mod control {
    pub const WRITE: u32 = 1 << 24;
    pub const READ: u32 = 2 << 24;
    pub const UNTAGGED: u32 = 0x500;
}

/// A SCSI request without its scatter list.
#[derive(Copy, Clone, Debug)]
pub struct ScsiIo<'a> {
    /// Bus and id, or the number of a RAID member.
    pub bus: u8,
    pub id: u8,
    pub member: bool,
    pub lun: u8,
    pub cdb: &'a [u8; 16],
    pub cdb_len: u8,
    pub control: u32,
    pub data_len: u32,
    pub sense: u32,
    pub index: u16,
}

pub fn scsi_io(io: &ScsiIo<'_>, wide: bool) -> Request {
    let function = if io.member {
        func::RAID_SCSI_IO
    } else {
        func::SCSI_IO
    };
    Request::new(function, SGL)
        .byte(0, io.id)
        .byte(1, io.bus)
        .byte(4, io.cdb_len)
        .byte(5, SENSE as u8)
        .byte(7, wide.into())
        .context(Context {
            kind: Kind::Scsi,
            index: io.index,
        })
        .byte(13, io.lun)
        .word(20, io.control)
        .copy(24, io.cdb)
        .word(40, io.data_len)
        .word(44, io.sense)
}

/// Terminate or look for commands. `context`: the command, for
/// [`Task::Abort`] and [`Task::Query`].
pub fn task_mgmt(task: Task, bus: u8, id: u8, lun: u8, link_reset: bool, context: u32) -> Request {
    Request::new(func::SCSI_TASK_MGMT, 52)
        .byte(0, id)
        .byte(1, bus)
        .byte(5, task as u8)
        .byte(7, if link_reset { 4 } else { 0 })
        .byte(13, lun)
        .word(48, context)
        .context(Context {
            kind: Kind::Task,
            index: 0,
        })
}

/// Whether the IOC did what the task management request asked for
/// (`mptscsih_taskmgmt_reply`).
pub fn task_done(task: Task, r: &Reply) -> bool {
    match r.status() {
        status::SUCCESS => true,
        _ if task == Task::Abort => r.0.word(20) == 1,
        status::TASK_TERMINATED | status::IOC_TERMINATED => true,
        _ => false,
    }
}

/// `ResponseCode` of a query: the target still has the command, or the IOC
/// has not sent it yet.
pub fn task_known(r: &Reply) -> bool {
    r.ok() && matches!(r.0.byte(4), 8 | 0x80)
}

/// What of a command its completion is judged by.
#[derive(Copy, Clone, Debug)]
pub struct Sent {
    /// Parallel SCSI, whose chips get some lengths wrong.
    pub spi: bool,
    pub data_len: u32,
    pub cdb: [u8; 2],
}

impl Sent {
    /// Least that a successful command transfers (Linux `scmd->underflow`).
    fn underflow(&self) -> u32 {
        if is_rw(self.cdb[0]) {
            self.data_len
        } else {
            0
        }
    }

    /// A READ or VERIFY that checks what it transfers.
    fn is_checked_read(&self) -> bool {
        match self.cdb[0] {
            0x08 | 0x88 => self.cdb[1] & 2 == 0,
            0x28 | 0xA8 | 0x2F | 0x8F => true,
            _ => false,
        }
    }
}

/// `SCSIState` bits.
mod scsi_state {
    pub const AUTOSENSE_VALID: u8 = 0x01;
    pub const AUTOSENSE_FAILED: u8 = 0x02;
    pub const NO_SCSI_STATUS: u8 = 0x04;
    pub const TERMINATED: u8 = 0x08;
}

/// The IOC lost its connection to a SAS device: `IOCLogInfo` says so.
pub fn is_nexus_loss(r: &Reply) -> bool {
    r.status() == status::IOC_TERMINATED
        && r.log_info().is_some_and(|i| i & 0xFFFF_0000 == 0x3117_0000)
}

/// What became of a command (`mptscsih_io_done`). `sense` is its autosense
/// space.
pub fn scsi_result(sent: &Sent, r: &Reply, sense: &mut [u8; SENSE]) -> ScsiResult {
    let b = &r.0[..];
    let (scsi_status, state) = (b.byte(12), b.byte(13));
    let moved = b.word(20).min(sent.data_len);
    let mut resid = sent.data_len - moved;
    let sensed = if state & scsi_state::AUTOSENSE_VALID != 0 {
        (b.word(24) as usize).min(SENSE)
    } else {
        0
    };
    let mut status = r.status();
    // Nothing moved because the device refused to start.
    if status == status::DATA_UNDERRUN
        && moved == 0
        && matches!(
            scsi_status,
            t10::STATUS_BUSY | t10::STATUS_RESERVATION_CONFLICT | t10::STATUS_TASK_SET_FULL
        )
    {
        status = status::SUCCESS;
    }
    let failed = || {
        if state & (scsi_state::AUTOSENSE_FAILED | scsi_state::NO_SCSI_STATUS) != 0 {
            Some(HostStatus::Error)
        } else if state & scsi_state::TERMINATED != 0 {
            Some(HostStatus::Reset)
        } else {
            None
        }
    };
    let valid = state & scsi_state::AUTOSENSE_VALID != 0;
    let host = match status {
        status::BUSY | status::INSUFFICIENT_RESOURCES => {
            return ScsiResult {
                status: t10::STATUS_BUSY,
                resid,
                ..ScsiResult::host(HostStatus::Ok)
            };
        }
        status::INVALID_BUS | status::INVALID_TARGETID | status::DEVICE_NOT_THERE => {
            Some(HostStatus::NoConnect)
        }
        status::IOC_TERMINATED | status::TASK_TERMINATED | status::EXT_TERMINATED => {
            Some(HostStatus::Reset)
        }
        status::RESIDUAL_MISMATCH => {
            (moved == 0 || moved < sent.underflow()).then_some(HostStatus::Error)
        }
        status::DATA_UNDERRUN if valid => None,
        // The 53C1030 ends commands well whose data did not all arrive.
        status::DATA_UNDERRUN if sent.spi && sent.is_checked_read() && resid != 0 => {
            Some(HostStatus::Error)
        }
        status::DATA_UNDERRUN => failed().or_else(|| {
            (moved < sent.underflow() && scsi_status != t10::STATUS_BUSY)
                .then_some(HostStatus::Error)
        }),
        status::DATA_OVERRUN | status::RECOVERED_ERROR | status::SUCCESS => {
            if status == status::DATA_OVERRUN {
                resid = 0;
            }
            if valid {
                if sent.spi {
                    fix_1030_sense(sent.data_len, moved, sense);
                }
                None
            } else {
                failed()
            }
        }
        _ => Some(HostStatus::Error),
    };
    match host {
        Some(h) => ScsiResult {
            resid,
            ..ScsiResult::host(h)
        },
        None if scsi_status == t10::STATUS_CHECK_CONDITION => {
            ScsiResult::check(resid, &sense[..sensed])
        }
        None => ScsiResult {
            status: scsi_status,
            resid,
            ..ScsiResult::host(HostStatus::Ok)
        },
    }
}

/// The 53C1030 may move less than it says when a tape or disk reports an
/// incorrect length. Sense data that does not add up becomes a medium error,
/// so that nobody takes the data for good.
fn fix_1030_sense(len: u32, moved: u32, s: &mut [u8; SENSE]) {
    // ILI.
    if s[2] & 0x20 == 0 {
        return;
    }
    let short = u32::from_be_bytes([s[3], s[4], s[5], s[6]]);
    let adds_up = if s[3] & 0x80 != 0 {
        len == moved
    } else {
        len == moved.wrapping_add(short)
    };
    if !adds_up {
        s[2] = t10::SENSE_KEY_MEDIUM_ERROR;
        s[12] = 0xFF;
        s[13] = 0xFF;
    }
}

// ── configuration pages ───────────────────────────────────────────

/// Which configuration page.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Page {
    Plain { kind: u8, number: u8 },
    Extended { kind: u8, number: u8 },
}

const EXTENDED: u8 = 0x0F;

impl Page {
    const fn plain(kind: u8, number: u8) -> Self {
        Self::Plain { kind, number }
    }
    const fn extended(kind: u8, number: u8) -> Self {
        Self::Extended { kind, number }
    }
    pub const IOC_1: Self = Self::plain(1, 1);
    pub const IOC_2: Self = Self::plain(1, 2);
    pub const IOC_3: Self = Self::plain(1, 3);
    pub const IOC_4: Self = Self::plain(1, 4);
    pub const SCSI_PORT_0: Self = Self::plain(3, 0);
    pub const SCSI_PORT_2: Self = Self::plain(3, 2);
    pub const SCSI_DEVICE_0: Self = Self::plain(4, 0);
    pub const SCSI_DEVICE_1: Self = Self::plain(4, 1);
    pub const RAID_VOLUME_0: Self = Self::plain(8, 0);
    pub const MANUFACTURING_0: Self = Self::plain(9, 0);
    pub const RAID_DISK_0: Self = Self::plain(10, 0);
    pub const RAID_DISK_1: Self = Self::plain(10, 1);
    pub const SAS_IO_UNIT_0: Self = Self::extended(0x10, 0);
    pub const SAS_IO_UNIT_1: Self = Self::extended(0x10, 1);
    pub const SAS_DEVICE_0: Self = Self::extended(0x12, 0);

    /// `PageVersion` to ask for. Only extended pages have changed layout.
    fn version(self) -> u8 {
        match self {
            Self::Plain { .. } => 0,
            Self::Extended { .. } if self == Self::SAS_IO_UNIT_0 => 4,
            Self::Extended { .. } if self == Self::SAS_IO_UNIT_1 => 7,
            Self::Extended { .. } => 5,
        }
    }
}

/// A page's header: how the IOC names the page, and its size.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PageHeader {
    version: u8,
    number: u8,
    /// With its attributes, which a write has to give back.
    kind: u8,
    extended: Option<u8>,
    /// Dwords, with the header.
    dwords: u16,
}

impl PageHeader {
    /// Enough to ask for the real one.
    pub fn of(page: Page) -> Self {
        let (kind, number, extended) = match page {
            Page::Plain { kind, number } => (kind, number, None),
            Page::Extended { kind, number } => (EXTENDED, number, Some(kind)),
        };
        Self {
            version: page.version(),
            number,
            kind,
            extended,
            dwords: 0,
        }
    }

    pub fn parse(self, r: &Reply) -> Self {
        let b = &r.0[..];
        let extended = self.extended.map(|_| b.byte(6));
        Self {
            version: b.byte(20),
            number: b.byte(22),
            kind: b.byte(23),
            extended,
            dwords: match extended {
                Some(_) => b.half(4),
                None => b.byte(21).into(),
            },
        }
    }

    pub fn len(&self) -> usize {
        usize::from(self.dwords) * 4
    }

    pub fn is_empty(&self) -> bool {
        self.dwords == 0
    }

    /// The first four bytes of the page itself, for one made up from scratch.
    pub fn to_bytes(self) -> [u8; 4] {
        [self.version, self.dwords as u8, self.number, self.kind]
    }
}

/// What to do with a page.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PageAction {
    Header = 0,
    ReadCurrent = 1,
    WriteCurrent = 2,
    WriteNvram = 4,
    ReadNvram = 6,
}

pub fn config(
    action: PageAction,
    h: &PageHeader,
    address: u32,
    fmt: SgeFormat,
    dma: u64,
) -> Request {
    let out = matches!(action, PageAction::WriteCurrent | PageAction::WriteNvram);
    let r = Request::new(func::CONFIG, 28 + fmt.size())
        .byte(0, action as u8)
        .byte(20, h.version)
        .byte(22, h.number)
        .byte(23, h.kind & 0x0F)
        .word(24, address)
        .copy(28, fmt.single(out, h.len() as u32, dma).as_bytes())
        .context(Context {
            kind: Kind::Base,
            index: 0,
        });
    match h.extended {
        Some(kind) => r.half(4, h.dwords).byte(6, kind),
        None => r.byte(21, h.dwords as u8),
    }
}

/// How a SAS page is addressed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SasAddr {
    /// The page after the one with this handle; `0xFFFF` for the first.
    After(u16),
    /// Device page: bus and id.
    Target(u8, u8),
}

impl SasAddr {
    pub fn encode(self) -> u32 {
        match self {
            Self::After(h) => h.into(),
            Self::Target(bus, id) => 1 << 28 | u32::from(bus) << 8 | u32::from(id),
        }
    }
}

/// Operations of [`sas_control`].
pub const SAS_OP_CLEAR_NOT_PRESENT: u8 = 1;

pub fn sas_control(operation: u8) -> Request {
    Request::new(func::SAS_IO_UNIT_CONTROL, 32)
        .byte(0, operation)
        .context(Context {
            kind: Kind::Base,
            index: 0,
        })
}

/// Stop the RAID engine's own I/O, or let it go on.
pub fn raid_quiesce(quiesce: bool, bus: u8, id: u8, fmt: SgeFormat) -> Request {
    Request::new(func::RAID_ACTION, 20 + fmt.size())
        .byte(0, if quiesce { 6 } else { 7 })
        .byte(4, id)
        .byte(5, bus)
        .copy(20, fmt.single(false, 0, u64::MAX).as_bytes())
        .context(Context {
            kind: Kind::Base,
            index: 0,
        })
}

// ── events ────────────────────────────────────────────────────────

/// One asynchronous event.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub code: u8,
    pub context: u32,
    /// The IOC wants to hear that it arrived.
    pub ack: bool,
    /// `IOCLogInfo` came along.
    pub logged: bool,
    pub data: [u8; REPLY_FRAME - 28],
}

impl Event {
    pub fn parse(r: &Reply) -> Self {
        let b = &r.0[..];
        let mut data = b.at::<{ REPLY_FRAME - 28 }>(28);
        // What follows the data in the frame is left over from other replies.
        let len = usize::from(b.half(0)) * 4;
        if let Some(rest) = data.get_mut(len..) {
            rest.fill(0);
        }
        Self {
            code: b.byte(20),
            context: b.word(24),
            ack: b.byte(6) & 1 != 0,
            logged: r.log_info().is_some(),
            data,
        }
    }

    pub fn acknowledge(&self, index: u16) -> Request {
        Request::new(func::EVENT_ACK, 20)
            .context(Context {
                kind: Kind::EventAck,
                index,
            })
            .word(12, self.code.into())
            .word(16, self.context)
    }
}
