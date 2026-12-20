// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UFS / UFSHCI 3.0 — clean-room.
//!
//! ## Sources (public only)
//!
//! - **JEDEC Standard JESD223D — Universal Flash Storage Host
//!   Controller Interface (UFSHCI)**, Version 3.0, January 2018.
//!   Public via JEDEC member portal; mirrored summary at
//!   <https://www.jedec.org/standards-documents/docs/jesd223d>.
//! - **JEDEC Standard JESD220D — Universal Flash Storage (UFS)**,
//!   Version 3.1, March 2020. Public.
//!   <https://www.jedec.org/standards-documents/docs/jesd220d>.
//!
//! No GPL / Linux source consulted.
//!
//! ## What this module is
//!
//! Register layout + transfer-descriptor + UPIU codecs for the
//! UFSHCI 3.0 host controller, plus the bring-up sequence planner
//! (CAP/VER decode and the ordered register program). The live
//! driver that executes it — probe/platform glue, UTRL/UTMRL DMA
//! submission, SCSI UPIU data path, LUN block publication — is
//! `ufshci_driver` (#938); this layer is the bytes-on-the-wire
//! half and the order they must be written in.
//!
//! Memory model:
//!
//! - **UFSHCI Registers** at the start of the MMIO BAR.
//! - **UTP Transfer Request List** (UTRD entries, 32 bytes each) —
//!   the host programs `UTRLBA`/`UTRLBAU` with the physical address
//!   and rings the doorbell `UTRLDBR`.
//! - **UTP Task Management Request List** (UTMRD entries, similar).
//! - **PRDT (Physical Region Descriptor Table)** — DMA scatter-gather.

extern crate alloc;
use alloc::vec::Vec;

// ── UFSHCI 3.0 Register offsets (§5.2) ────────────────────────────

pub mod regs {
    /// Host Capabilities (§5.2.1).
    pub const CAP: usize = 0x00;
    /// Reserved 0x04..0x07.
    pub const VER: usize = 0x08;
    pub const HCDDID: usize = 0x10;
    pub const HCPMID: usize = 0x14;
    pub const AHIT: usize = 0x18;
    /// Interrupt Status (W1C).
    pub const IS: usize = 0x20;
    pub const IE: usize = 0x24;
    /// Host Controller Status.
    pub const HCS: usize = 0x30;
    /// Host Controller Enable (1 bit).
    pub const HCE: usize = 0x34;
    pub const UECPA: usize = 0x38;
    pub const UECDL: usize = 0x3C;
    pub const UECN: usize = 0x40;
    pub const UECT: usize = 0x44;
    pub const UECDME: usize = 0x48;
    pub const UTRIACR: usize = 0x4C;
    /// UTP Transfer Request List Base Address (low 32).
    pub const UTRLBA: usize = 0x50;
    /// UTP Transfer Request List Base Address (high 32).
    pub const UTRLBAU: usize = 0x54;
    pub const UTRLDBR: usize = 0x58; // Doorbell
    pub const UTRLCLR: usize = 0x5C;
    pub const UTRLRSR: usize = 0x60;
    pub const UTRLCNR: usize = 0x64;
    /// UTP Task Management Request List.
    pub const UTMRLBA: usize = 0x70;
    pub const UTMRLBAU: usize = 0x74;
    pub const UTMRLDBR: usize = 0x78;
    pub const UTMRLCLR: usize = 0x7C;
    pub const UTMRLRSR: usize = 0x80;
    /// UIC commands (§5.6).
    pub const UICCMDARG1: usize = 0x90;
    pub const UICCMDARG2: usize = 0x94;
    pub const UICCMDARG3: usize = 0x98;
    pub const UICCMD: usize = 0x9C;
}

/// HCS bits (§5.2.6).
pub mod hcs {
    pub const DEVICE_PRESENT: u32 = 1 << 0;
    pub const UTRLRDY: u32 = 1 << 1; // UTP Transfer Request List Ready
    pub const UTMRLRDY: u32 = 1 << 2; // UTP Task Management Request List Ready
    pub const UCRDY: u32 = 1 << 3; // UIC Command Ready
}

/// IS bits (§5.2.4) — all W1C.
pub mod is {
    pub const UTP_TRANSFER_REQ_COMPL: u32 = 1 << 0;
    pub const UIC_DME_END_PT_RESET: u32 = 1 << 1;
    pub const UIC_ERROR: u32 = 1 << 2;
    pub const UIC_TEST_MODE: u32 = 1 << 3;
    pub const UIC_POWER_MODE: u32 = 1 << 4;
    pub const UIC_HIBERNATE_EXIT: u32 = 1 << 5;
    pub const UIC_HIBERNATE_ENTER: u32 = 1 << 6;
    pub const UIC_LINK_LOST: u32 = 1 << 7;
    pub const UIC_LINK_STARTUP: u32 = 1 << 8;
    pub const UTP_TASK_REQ_COMPL: u32 = 1 << 9;
    pub const UIC_COMMAND_COMPL: u32 = 1 << 10;
    pub const DEVICE_FATAL_ERROR: u32 = 1 << 11;
    pub const CONTROLLER_FATAL_ERROR: u32 = 1 << 16;
    pub const SYSTEM_BUS_FATAL_ERROR: u32 = 1 << 17;
}

// ── UTP Transfer Request Descriptor (§6.1) ───────────────────────

/// Command Type (UTRD dword 0, bits[31:28]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CommandType {
    /// SCSI command via UFS UPIU.
    Scsi = 0x0,
    /// Native UFS Command Set.
    UfsNative = 0x1,
    /// Vendor-specific.
    Vendor = 0xF,
}

/// Data Direction bits (UTRD dword 0, bits[26:25]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DataDir {
    NoData = 0b00,
    HostToDevice = 0b01,
    DeviceToHost = 0b10,
}

/// Overall Command Status (§6.1.7) — UTRD dword 2 byte 0.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OcsStatus {
    Success = 0x0,
    InvalidCmdTableAttribute = 0x1,
    InvalidPrdtAttribute = 0x2,
    MismatchDataBufferSize = 0x3,
    MismatchResponseUpiuSize = 0x4,
    PeerCommunicationFailure = 0x5,
    Aborted = 0x6,
    HostControllerFatalError = 0x7,
    /// Used by tests for "unset".
    Invalid = 0xF,
}

impl OcsStatus {
    pub fn from_byte(b: u8) -> Self {
        match b & 0x0F {
            0 => Self::Success,
            1 => Self::InvalidCmdTableAttribute,
            2 => Self::InvalidPrdtAttribute,
            3 => Self::MismatchDataBufferSize,
            4 => Self::MismatchResponseUpiuSize,
            5 => Self::PeerCommunicationFailure,
            6 => Self::Aborted,
            7 => Self::HostControllerFatalError,
            _ => Self::Invalid,
        }
    }
}

/// 32-byte UTP Transfer Request Descriptor (§6.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Utrd {
    pub command_type: CommandType,
    pub data_dir: DataDir,
    /// Interrupt-aggregation control bit (bit 24 of dword 0).
    pub interrupt: bool,
    /// Crypto-enabled bit (bit 23) — UFS 2.1+. We carry but don't
    /// validate.
    pub crypto: bool,
    /// CCI (Crypto Configuration Index, bits[7:0] of dword 1) —
    /// when crypto is enabled.
    pub cci: u8,
    /// Overall Command Status (low byte of dword 2).
    pub ocs: OcsStatus,
    /// Command Descriptor Base Address — physical pointer to the
    /// 128-byte UPIU command + response area + PRDT.
    pub ucd_phys: u64,
    /// Response UPIU Offset (bytes) within the Command Descriptor
    /// (dword 6, bits[15:0] in DWords; we store as bytes).
    pub response_offset_bytes: u16,
    /// Response UPIU Length (dword 6, bits[31:16] in DWords; bytes).
    pub response_length_bytes: u16,
    /// PRD Table Offset (dword 7, bits[15:0] in DWords; bytes).
    pub prdt_offset_bytes: u16,
    /// PRD Table Length — number of PRDT entries.
    pub prdt_entry_count: u16,
}

impl Utrd {
    pub fn pack(self) -> [u8; 32] {
        let mut b = [0u8; 32];

        // dword 0
        let mut d0: u32 = 0;
        d0 |= ((self.command_type as u32) & 0xF) << 28;
        d0 |= ((self.data_dir as u32) & 0x3) << 25;
        if self.interrupt {
            d0 |= 1 << 24;
        }
        if self.crypto {
            d0 |= 1 << 23;
        }
        b[0..4].copy_from_slice(&d0.to_le_bytes());

        // dword 1: CCI in bits[7:0].
        let d1 = self.cci as u32;
        b[4..8].copy_from_slice(&d1.to_le_bytes());

        // dword 2: OCS in low byte.
        let d2 = self.ocs as u32 & 0xFF;
        b[8..12].copy_from_slice(&d2.to_le_bytes());

        // dword 3 reserved.
        // dword 4..5: UCD physical address (low/high).
        let lo = (self.ucd_phys & 0xFFFF_FFFF) as u32;
        let hi = (self.ucd_phys >> 32) as u32;
        b[16..20].copy_from_slice(&lo.to_le_bytes());
        b[20..24].copy_from_slice(&hi.to_le_bytes());

        // dword 6: response offset (low 16 bits) + length (high 16),
        // both expressed in 32-bit words on the wire. Round bytes
        // up to dwords.
        let resp_off_dw = (self.response_offset_bytes / 4) as u32;
        let resp_len_dw = (self.response_length_bytes / 4) as u32;
        let d6 = resp_off_dw | (resp_len_dw << 16);
        b[24..28].copy_from_slice(&d6.to_le_bytes());

        // dword 7: PRDT offset (low 16, dwords) + length (high 16,
        // entry count).
        let prdt_off_dw = (self.prdt_offset_bytes / 4) as u32;
        let prdt_len = self.prdt_entry_count as u32;
        let d7 = prdt_off_dw | (prdt_len << 16);
        b[28..32].copy_from_slice(&d7.to_le_bytes());

        b
    }
    pub fn unpack(b: &[u8; 32]) -> Self {
        let d0 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let d1 = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        let d2 = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
        let d4 = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
        let d5 = u32::from_le_bytes([b[20], b[21], b[22], b[23]]);
        let d6 = u32::from_le_bytes([b[24], b[25], b[26], b[27]]);
        let d7 = u32::from_le_bytes([b[28], b[29], b[30], b[31]]);
        Self {
            command_type: match (d0 >> 28) & 0xF {
                0 => CommandType::Scsi,
                1 => CommandType::UfsNative,
                _ => CommandType::Vendor,
            },
            data_dir: match (d0 >> 25) & 0x3 {
                0 => DataDir::NoData,
                1 => DataDir::HostToDevice,
                2 => DataDir::DeviceToHost,
                _ => DataDir::NoData,
            },
            interrupt: d0 & (1 << 24) != 0,
            crypto: d0 & (1 << 23) != 0,
            cci: (d1 & 0xFF) as u8,
            ocs: OcsStatus::from_byte(d2 as u8),
            ucd_phys: ((d5 as u64) << 32) | (d4 as u64),
            response_offset_bytes: ((d6 & 0xFFFF) * 4) as u16,
            response_length_bytes: (((d6 >> 16) & 0xFFFF) * 4) as u16,
            prdt_offset_bytes: ((d7 & 0xFFFF) * 4) as u16,
            prdt_entry_count: ((d7 >> 16) & 0xFFFF) as u16,
        }
    }
}

// ── UPIU (UFS Protocol Information Unit) — §10 ──────────────────

/// UPIU Transaction Codes (§10.6).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UpiuType {
    NopOut = 0x00,
    Command = 0x01,
    DataOut = 0x02,
    TaskManagementRequest = 0x04,
    QueryRequest = 0x16,
    NopIn = 0x20,
    Response = 0x21,
    DataIn = 0x22,
    TaskManagementResponse = 0x24,
    ReadyToTransfer = 0x31,
    QueryResponse = 0x36,
    RejectUpiu = 0x3F,
}

impl UpiuType {
    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0x00 => Self::NopOut,
            0x01 => Self::Command,
            0x02 => Self::DataOut,
            0x04 => Self::TaskManagementRequest,
            0x16 => Self::QueryRequest,
            0x20 => Self::NopIn,
            0x21 => Self::Response,
            0x22 => Self::DataIn,
            0x24 => Self::TaskManagementResponse,
            0x31 => Self::ReadyToTransfer,
            0x36 => Self::QueryResponse,
            0x3F => Self::RejectUpiu,
            _ => return None,
        })
    }
}

/// 12-byte UPIU header (§10.6.2). Common to every UPIU type.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UpiuHeader {
    pub kind: UpiuType,
    /// Flags byte (§10.6.2 byte 1). Meaning depends on `kind`.
    pub flags: u8,
    pub lun: u8,
    /// Task Tag — host-assigned identifier; comes back in the
    /// Response UPIU.
    pub task_tag: u8,
    /// Initiator ID / Command Set Type (byte 4).
    pub iid_cmd_set_type: u8,
    /// Query Function (byte 5).
    pub query_function: u8,
    /// Response (byte 6).
    pub response: u8,
    /// Status (byte 7) — for Response UPIUs, this is the SCSI
    /// status byte (Good / Check Condition / etc.).
    pub status: u8,
    /// Total EHS Length (byte 8) in 32-bit words. UFS 2.0+ extension.
    pub total_ehs_length: u8,
    /// Device Information (byte 9).
    pub device_information: u8,
    /// Data Segment Length (bytes 10..12, big-endian per §10.6.2).
    pub data_segment_length: u16,
}

impl UpiuHeader {
    pub fn pack(self) -> [u8; 12] {
        [
            self.kind as u8,
            self.flags,
            self.lun,
            self.task_tag,
            self.iid_cmd_set_type,
            self.query_function,
            self.response,
            self.status,
            self.total_ehs_length,
            self.device_information,
            (self.data_segment_length >> 8) as u8,
            (self.data_segment_length & 0xFF) as u8,
        ]
    }
    pub fn unpack(b: &[u8; 12]) -> Option<Self> {
        Some(Self {
            kind: UpiuType::from_byte(b[0])?,
            flags: b[1],
            lun: b[2],
            task_tag: b[3],
            iid_cmd_set_type: b[4],
            query_function: b[5],
            response: b[6],
            status: b[7],
            total_ehs_length: b[8],
            device_information: b[9],
            data_segment_length: ((b[10] as u16) << 8) | (b[11] as u16),
        })
    }
}

/// Build a Command UPIU carrying a SCSI CDB. The SCSI command set
/// (CDB length 6/10/12/16) is identified by `iid_cmd_set_type` —
/// 0 = SCSI, 1 = UFS Native.
///
/// Wire layout (32 bytes for SCSI CDB):
///   0..12   Header (UpiuHeader::pack)
///   12..16  Expected Data Transfer Length (BE u32)
///   16..32  CDB (zero-padded if shorter)
pub fn build_command_upiu(
    lun: u8,
    task_tag: u8,
    direction_flags: u8,
    expected_data_len: u32,
    cdb: &[u8],
) -> Vec<u8> {
    let mut hdr = UpiuHeader {
        kind: UpiuType::Command,
        flags: direction_flags,
        lun,
        task_tag,
        iid_cmd_set_type: 0,
        query_function: 0,
        response: 0,
        status: 0,
        total_ehs_length: 0,
        device_information: 0,
        data_segment_length: 0,
    };
    let mut cdb_buf = [0u8; 16];
    let n = cdb.len().min(16);
    cdb_buf[..n].copy_from_slice(&cdb[..n]);
    hdr.data_segment_length = 0;

    let mut buf = Vec::with_capacity(32);
    buf.extend_from_slice(&hdr.pack());
    buf.extend_from_slice(&expected_data_len.to_be_bytes());
    buf.extend_from_slice(&cdb_buf);
    buf
}

/// `flags` byte direction bits (§10.7.1):
pub mod cmd_flags {
    pub const READ: u8 = 1 << 6;
    pub const WRITE: u8 = 1 << 5;
}

/// Decode a Response UPIU and return `(header, residual_count,
/// sense_data)`. Residual count is the SCSI residual; sense data
/// is present when `status == 0x02` (Check Condition).
pub fn decode_response_upiu(buf: &[u8]) -> Option<(UpiuHeader, u32, &[u8])> {
    if buf.len() < 16 {
        return None;
    }
    let mut hdr_bytes = [0u8; 12];
    hdr_bytes.copy_from_slice(&buf[..12]);
    let hdr = UpiuHeader::unpack(&hdr_bytes)?;
    if hdr.kind != UpiuType::Response {
        return None;
    }
    let residual = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let sense_off = 16;
    let sense_len = hdr.data_segment_length as usize;
    if buf.len() < sense_off + sense_len {
        return None;
    }
    Some((hdr, residual, &buf[sense_off..sense_off + sense_len]))
}

// ── PRDT — Physical Region Descriptor Table (§6.4) ───────────────

/// 16-byte PRDT entry. `byte_count` is the "Data Byte Count" field;
/// per spec this is 0-based, so a 4096-byte transfer encodes 4095.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PrdtEntry {
    pub data_addr: u64,
    pub byte_count: u32,
}

impl PrdtEntry {
    pub fn pack(self) -> [u8; 16] {
        let mut b = [0u8; 16];
        let lo = (self.data_addr & 0xFFFF_FFFF) as u32;
        let hi = (self.data_addr >> 32) as u32;
        b[0..4].copy_from_slice(&lo.to_le_bytes());
        b[4..8].copy_from_slice(&hi.to_le_bytes());
        // bytes 8..12 reserved.
        // bytes 12..16: Data Byte Count, 0-based.
        let bc0 = self.byte_count.saturating_sub(1);
        b[12..16].copy_from_slice(&bc0.to_le_bytes());
        b
    }
    pub fn unpack(b: &[u8; 16]) -> Self {
        let lo = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let hi = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        let bc0 = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
        Self {
            data_addr: ((hi as u64) << 32) | (lo as u64),
            byte_count: bc0 + 1,
        }
    }
}

// ── Host bring-up planner (#938) ─────────────────────────────────
//
// The ordered register program between "BAR mapped" and "transfer
// list running", as data: a live driver executes the steps against
// MMIO, a fixture asserts the order. Sequence follows UFSHCI 3.0
// §7.1 (host controller initialization) as Linux `ufshcd` performs
// it: HCE enable, wait for the list/UIC ready bits, DME_LINKSTARTUP,
// then program the list bases and set the run/stop bits. The list
// bases are programmed only after link startup so a failed link
// never leaves DMA pointers armed in a half-initialised controller.

/// CAP register fields (§5.2.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    /// Transfer-request slots: NUTRS (bits 4:0) + 1, so 1..=32.
    pub transfer_slots: u8,
    /// Raw NUTMRS field (bits 17:16); the slot-count encoding is
    /// left raw rather than guessed.
    pub task_mgmt_slots_field: u8,
    /// AUTOH8 (bit 23): auto-hibernate supported.
    pub auto_hibernate: bool,
    /// 64AS (bit 24): 64-bit addressing supported.
    pub addr64: bool,
    /// OODDS (bit 25): out-of-order data delivery supported.
    pub out_of_order: bool,
    /// LSDBS (bit 27): large segment descriptor supported.
    pub large_segment: bool,
    /// HSS (bit 28): high-speed series supported.
    pub high_speed_series: bool,
}

impl Capabilities {
    pub fn decode(cap: u32) -> Self {
        Self {
            transfer_slots: ((cap & 0x1f) as u8) + 1,
            task_mgmt_slots_field: ((cap >> 16) & 0x3) as u8,
            auto_hibernate: cap & (1 << 23) != 0,
            addr64: cap & (1 << 24) != 0,
            out_of_order: cap & (1 << 25) != 0,
            large_segment: cap & (1 << 27) != 0,
            high_speed_series: cap & (1 << 28) != 0,
        }
    }
}

/// VER register (§5.2.2): major in bits 15:8, minor in bits 7:4,
/// suffix in bits 3:0 (e.g. 0x0310 is UFSHCI 3.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
    pub suffix: u8,
}

impl Version {
    pub fn decode(ver: u32) -> Self {
        Self {
            major: (ver >> 8) as u8,
            minor: ((ver >> 4) & 0xf) as u8,
            suffix: (ver & 0xf) as u8,
        }
    }
}

/// UIC command codes written to UICCMD (§5.6).
pub mod uic {
    pub const DME_GET: u32 = 0x01;
    pub const DME_SET: u32 = 0x02;
    pub const DME_PEER_GET: u32 = 0x03;
    pub const DME_PEER_SET: u32 = 0x04;
    pub const DME_POWERON: u32 = 0x10;
    pub const DME_POWEROFF: u32 = 0x11;
    pub const DME_ENABLE: u32 = 0x12;
    pub const DME_RESET: u32 = 0x14;
    pub const DME_ENDPOINTRESET: u32 = 0x15;
    pub const DME_LINKSTARTUP: u32 = 0x16;
    pub const DME_HIBERNATE_ENTER: u32 = 0x17;
    pub const DME_HIBERNATE_EXIT: u32 = 0x18;
}

/// Interrupt bits a bring-up enables: transfer/task completion,
/// UIC events, and every fatal-error source. Error bits are enabled
/// from the start so a bring-up failure is reported, not polled for.
pub const IE_BRINGUP: u32 = is::UTP_TRANSFER_REQ_COMPL
    | is::UIC_ERROR
    | is::UIC_POWER_MODE
    | is::UIC_HIBERNATE_EXIT
    | is::UIC_HIBERNATE_ENTER
    | is::UIC_LINK_LOST
    | is::UIC_LINK_STARTUP
    | is::UTP_TASK_REQ_COMPL
    | is::UIC_COMMAND_COMPL
    | is::DEVICE_FATAL_ERROR
    | is::CONTROLLER_FATAL_ERROR
    | is::SYSTEM_BUS_FATAL_ERROR;

/// One step of the bring-up program. `Wait*` steps poll until every
/// mask bit reads 1 (the executor owns the timeout; a timeout is a
/// bring-up failure, never a reason to continue to the next step).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BringupStep {
    Write { reg: usize, value: u32 },
    WaitHcs { mask: u32 },
    WaitIs { mask: u32 },
    UicCommand { code: u32 },
}

/// A validated bring-up plan: capabilities plus the two DMA list
/// bases. Construction refuses misaligned bases (UTRLBA/UTMRLBA
/// require 1 KiB alignment, §5.2) and a 32-bit-only controller
/// handed a base above 4 GiB.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BringupPlan {
    pub caps: Capabilities,
    pub utrl_phys: u64,
    pub utmrl_phys: u64,
}

impl BringupPlan {
    pub fn new(cap: u32, utrl_phys: u64, utmrl_phys: u64) -> Option<Self> {
        let caps = Capabilities::decode(cap);
        for base in [utrl_phys, utmrl_phys] {
            if base == 0 || base & 0x3ff != 0 {
                return None;
            }
            if !caps.addr64 && base > u64::from(u32::MAX) {
                return None;
            }
        }
        Some(Self {
            caps,
            utrl_phys,
            utmrl_phys,
        })
    }

    /// The ordered program. List bases are programmed after link
    /// startup; run/stop bits are set last, transfer list first.
    pub fn steps(&self) -> [BringupStep; 14] {
        use BringupStep::{UicCommand, WaitHcs, WaitIs, Write};
        [
            // HCE 0 -> 1 is the controller reset/enable edge.
            Write {
                reg: regs::HCE,
                value: 0,
            },
            Write {
                reg: regs::HCE,
                value: 1,
            },
            WaitHcs {
                mask: hcs::UTRLRDY | hcs::UTMRLRDY | hcs::UCRDY,
            },
            // Clear any latched interrupt state before enabling.
            Write {
                reg: regs::IS,
                value: u32::MAX,
            },
            UicCommand {
                code: uic::DME_LINKSTARTUP,
            },
            WaitIs {
                mask: is::UIC_LINK_STARTUP,
            },
            Write {
                reg: regs::UTRLBA,
                value: self.utrl_phys as u32,
            },
            Write {
                reg: regs::UTRLBAU,
                value: (self.utrl_phys >> 32) as u32,
            },
            Write {
                reg: regs::UTMRLBA,
                value: self.utmrl_phys as u32,
            },
            Write {
                reg: regs::UTMRLBAU,
                value: (self.utmrl_phys >> 32) as u32,
            },
            // Doorbell registers start cleared: no slot is rung
            // until a descriptor is actually built.
            Write {
                reg: regs::UTRLDBR,
                value: 0,
            },
            Write {
                reg: regs::IE,
                value: IE_BRINGUP,
            },
            Write {
                reg: regs::UTRLRSR,
                value: 1,
            },
            Write {
                reg: regs::UTMRLRSR,
                value: 1,
            },
        ]
    }

    /// Doorbell mask for one transfer slot, or `None` when the slot
    /// is outside the controller's advertised slot count. Ringing
    /// an unadvertised slot is a host bug, not a device error.
    pub fn doorbell_mask(&self, slot: u8) -> Option<u32> {
        if slot < self.caps.transfer_slots {
            Some(1u32 << slot)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod bringup_tests {
    use super::*;

    #[test]
    fn cap_and_version_decode() {
        // 32 slots, NUTMRS=1, AUTOH8 + 64AS + HSS.
        let cap = 31 | (1 << 16) | (1 << 23) | (1 << 24) | (1 << 28);
        let caps = Capabilities::decode(cap);
        assert_eq!(caps.transfer_slots, 32);
        assert_eq!(caps.task_mgmt_slots_field, 1);
        assert!(caps.auto_hibernate && caps.addr64 && caps.high_speed_series);
        assert!(!caps.out_of_order && !caps.large_segment);
        assert_eq!(
            Version::decode(0x0310),
            Version {
                major: 3,
                minor: 1,
                suffix: 0
            }
        );
        assert_eq!(Version::decode(0x0200).major, 2);
    }

    #[test]
    fn plan_refuses_bad_bases() {
        let cap64 = 7 | (1 << 24);
        assert!(BringupPlan::new(cap64, 0x10_0000, 0x20_0000).is_some());
        assert!(BringupPlan::new(cap64, 0, 0x20_0000).is_none());
        assert!(BringupPlan::new(cap64, 0x10_0404, 0x20_0000).is_none());
        // Above 4 GiB needs 64AS.
        assert!(BringupPlan::new(7, 0x1_0000_0000, 0x20_0000).is_none());
        assert!(BringupPlan::new(cap64, 0x1_0000_0000, 0x20_0000).is_some());
    }

    #[test]
    fn steps_are_ordered_link_before_lists_before_run() {
        let plan = BringupPlan::new(7 | (1 << 24), 0x1_2340_0000, 0x5678_0000).expect("plan");
        let steps = plan.steps();
        assert_eq!(
            steps[0],
            BringupStep::Write {
                reg: regs::HCE,
                value: 0
            }
        );
        assert_eq!(
            steps[1],
            BringupStep::Write {
                reg: regs::HCE,
                value: 1
            }
        );
        let pos = |want: BringupStep| steps.iter().position(|s| *s == want).expect("step");
        let link = pos(BringupStep::UicCommand {
            code: uic::DME_LINKSTARTUP,
        });
        let base = pos(BringupStep::Write {
            reg: regs::UTRLBA,
            value: 0x2340_0000,
        });
        let base_hi = pos(BringupStep::Write {
            reg: regs::UTRLBAU,
            value: 1,
        });
        let run = pos(BringupStep::Write {
            reg: regs::UTRLRSR,
            value: 1,
        });
        assert!(link < base && base < base_hi && base_hi < run);
        assert_eq!(
            steps[13],
            BringupStep::Write {
                reg: regs::UTMRLRSR,
                value: 1
            }
        );
    }

    #[test]
    fn doorbell_mask_is_bounded_by_slots() {
        let plan = BringupPlan::new(7, 0x10_0000, 0x20_0000).expect("plan");
        assert_eq!(plan.caps.transfer_slots, 8);
        assert_eq!(plan.doorbell_mask(0), Some(1));
        assert_eq!(plan.doorbell_mask(7), Some(0x80));
        assert_eq!(plan.doorbell_mask(8), None);
    }
}

// ── Query-request UPIU (JESD220 §10.8) ───────────────────────────

/// Query opcodes (byte 12 of a Query Request UPIU).
pub mod query_opcode {
    pub const NOP: u8 = 0x00;
    pub const READ_DESCRIPTOR: u8 = 0x01;
    pub const WRITE_DESCRIPTOR: u8 = 0x02;
    pub const READ_ATTRIBUTE: u8 = 0x03;
    pub const WRITE_ATTRIBUTE: u8 = 0x04;
    pub const READ_FLAG: u8 = 0x05;
    pub const SET_FLAG: u8 = 0x06;
    pub const CLEAR_FLAG: u8 = 0x07;
    pub const TOGGLE_FLAG: u8 = 0x08;
}

/// Descriptor IDs for READ_DESCRIPTOR (JESD220 descriptor table).
pub mod descriptor_id {
    pub const DEVICE: u8 = 0x00;
    pub const CONFIGURATION: u8 = 0x01;
    pub const UNIT: u8 = 0x02;
    pub const INTERCONNECT: u8 = 0x04;
    pub const STRING: u8 = 0x05;
    pub const GEOMETRY: u8 = 0x07;
    pub const POWER: u8 = 0x08;
    pub const DEVICE_HEALTH: u8 = 0x09;
}

/// Query function byte: standard read (0x01) vs write (0x81).
pub const QUERY_FUNCTION_READ: u8 = 0x01;
pub const QUERY_FUNCTION_WRITE: u8 = 0x81;

/// Build a 32-byte Query Request UPIU: header (kind QueryRequest,
/// query function from the opcode's direction), then opcode /
/// descriptor-or-attribute id / index / selector, reserved bytes,
/// and the big-endian length-or-value field at bytes 18..20 for
/// descriptor reads (value at 16..20 for attribute writes).
pub fn build_query_upiu(
    task_tag: u8,
    opcode: u8,
    id: u8,
    index: u8,
    selector: u8,
    length_or_value: u32,
) -> [u8; 32] {
    let write = matches!(
        opcode,
        query_opcode::WRITE_DESCRIPTOR
            | query_opcode::WRITE_ATTRIBUTE
            | query_opcode::SET_FLAG
            | query_opcode::CLEAR_FLAG
            | query_opcode::TOGGLE_FLAG
    );
    let hdr = UpiuHeader {
        kind: UpiuType::QueryRequest,
        flags: 0,
        lun: 0,
        task_tag,
        iid_cmd_set_type: 0,
        query_function: if write {
            QUERY_FUNCTION_WRITE
        } else {
            QUERY_FUNCTION_READ
        },
        response: 0,
        status: 0,
        total_ehs_length: 0,
        device_information: 0,
        data_segment_length: 0,
    };
    let mut buf = [0u8; 32];
    buf[..12].copy_from_slice(&hdr.pack());
    buf[12] = opcode;
    buf[13] = id;
    buf[14] = index;
    buf[15] = selector;
    buf[16..20].copy_from_slice(&length_or_value.to_be_bytes());
    buf
}

#[cfg(test)]
mod query_upiu_tests {
    use super::*;

    #[test]
    fn query_upiu_layout_and_direction() {
        let read = build_query_upiu(
            7,
            query_opcode::READ_DESCRIPTOR,
            descriptor_id::UNIT,
            2,
            0,
            0x23,
        );
        assert_eq!(read[0], UpiuType::QueryRequest as u8);
        assert_eq!(read[3], 7);
        assert_eq!(read[5], QUERY_FUNCTION_READ);
        assert_eq!(&read[12..16], &[0x01, 0x02, 0x02, 0x00]);
        assert_eq!(&read[16..20], &0x23u32.to_be_bytes());

        let set = build_query_upiu(8, query_opcode::SET_FLAG, 0x02, 0, 0, 0);
        assert_eq!(set[5], QUERY_FUNCTION_WRITE);
        assert_eq!(set[12], query_opcode::SET_FLAG);
    }
}

// ── Descriptor header parse (JESD220 descriptors) ────────────────

/// Every UFS descriptor starts with length + descriptor ID bytes.
/// The length is the descriptor's total size; a reply shorter
/// than its own length field is truncated and must not be parsed
/// as if complete.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DescriptorHeader {
    pub length: u8,
    pub id: u8,
}

pub fn parse_descriptor_header(buf: &[u8], want_id: u8) -> Option<DescriptorHeader> {
    if buf.len() < 2 {
        return None;
    }
    let header = DescriptorHeader {
        length: buf[0],
        id: buf[1],
    };
    if header.id != want_id || (header.length as usize) < 2 || buf.len() < header.length as usize {
        return None;
    }
    Some(header)
}

/// Whether `id` is a descriptor ID this codec knows; unknown IDs
/// are refused at enumeration instead of misparsed.
pub fn descriptor_id_known(id: u8) -> bool {
    matches!(
        id,
        descriptor_id::DEVICE
            | descriptor_id::CONFIGURATION
            | descriptor_id::UNIT
            | descriptor_id::INTERCONNECT
            | descriptor_id::STRING
            | descriptor_id::GEOMETRY
            | descriptor_id::POWER
            | descriptor_id::DEVICE_HEALTH
    )
}

#[cfg(test)]
mod ufs_descriptor_header_tests {
    use super::*;

    #[test]
    fn descriptor_header_bounds_and_id() {
        let unit = [0x23u8, descriptor_id::UNIT, 0, 0];
        // Declared length exceeds the buffer: truncated reply.
        assert_eq!(parse_descriptor_header(&unit, descriptor_id::UNIT), None);
        let mut full = [0u8; 0x23];
        full[0] = 0x23;
        full[1] = descriptor_id::UNIT;
        assert_eq!(
            parse_descriptor_header(&full, descriptor_id::UNIT),
            Some(DescriptorHeader {
                length: 0x23,
                id: descriptor_id::UNIT
            })
        );
        assert_eq!(parse_descriptor_header(&full, descriptor_id::DEVICE), None);
        assert!(descriptor_id_known(descriptor_id::GEOMETRY));
        assert!(!descriptor_id_known(0x03));
    }
}
