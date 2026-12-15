// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Grounded FW-mailbox admission formats for the Chelsio
//! T4/T5/T6 (`cxgb4`) datapath programme (#3950, slice 1).
//!
//! Every constant and layout here is transcribed from Linux
//! `drivers/net/ethernet/chelsio/cxgb4/t4fw_api.h` (the firmware
//! command interface) and `t4_pci_id_tbl.h`; the spec in
//! `drivers/net/specification/cxgb4.md` attributes each group.
//! Nothing is invented: mailbox register offsets, SGE queue
//! formats and CPL datapath messages are later slices and are
//! not guessed here.
//!
//! Pure `core` code compiled into **both** builds (built-in and
//! loadable `.ko`), mlx4 shared-engine shape. No I/O, no
//! allocation, not yet wired to probe: probe still refuses
//! honestly (see `cxgb4.rs`) until the mailbox transport slice
//! lands. No hardware claim is made — no Chelsio T4/T5/T6 is in
//! the recorded fleet.

/// Chelsio PCI vendor id (Linux `PCI_VENDOR_ID_CHELSIO`).
pub const PCI_VENDOR_CHELSIO: u16 = 0x1425;

// ── FW command framing (Linux `t4fw_api.h`) ────────────────────────
//
// Firmware commands are big-endian (`__be32` fields) — the
// opposite of bnxt HWRM. The generic header is two be32 words:
// `op_to_write` (opcode + request/read/write/exec bits) and
// `retval_len16` (return value + length in 16-byte units).

/// `FW_CMD_OP_S`: opcode shift in `op_to_write`.
pub const CMD_OP_SHIFT: u32 = 24;
/// `FW_CMD_REQUEST_F`: this is a request (vs response).
pub const CMD_REQUEST: u32 = 1 << 23;
/// `FW_CMD_READ_F`.
pub const CMD_READ: u32 = 1 << 22;
/// `FW_CMD_WRITE_F`.
pub const CMD_WRITE: u32 = 1 << 21;
/// `FW_CMD_EXEC_F`.
pub const CMD_EXEC: u32 = 1 << 20;
/// `FW_CMD_RETVAL_S` / `FW_CMD_RETVAL_M` in `retval_len16`.
pub const CMD_RETVAL_SHIFT: u32 = 8;
/// Return-value field mask after shifting.
pub const CMD_RETVAL_MASK: u32 = 0xff;
/// `FW_CMD_HELLO_RETRIES`: HELLO may race a MASTER reset, so
/// Linux retries it this many times.
pub const HELLO_RETRIES: u32 = 3;

/// Firmware command opcodes used by admission/bring-up (Linux
/// `enum fw_cmd_opcodes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FwOpcode {
    /// `FW_RESET_CMD`.
    Reset = 0x03,
    /// `FW_HELLO_CMD` — first command; negotiates MASTER/SLAVE
    /// and firmware revision.
    Hello = 0x04,
    /// `FW_BYE_CMD`.
    Bye = 0x05,
    /// `FW_INITIALIZE_CMD`.
    Initialize = 0x06,
    /// `FW_CAPS_CONFIG_CMD` — capability negotiation.
    CapsConfig = 0x07,
    /// `FW_PARAMS_CMD`.
    Params = 0x08,
    /// `FW_PFVF_CMD`.
    Pfvf = 0x09,
    /// `FW_IQ_CMD` — ingress queue allocation.
    Iq = 0x10,
    /// `FW_EQ_ETH_CMD` — Ethernet egress queue allocation.
    EqEth = 0x12,
    /// `FW_VI_CMD` — virtual interface allocation.
    Vi = 0x14,
    /// `FW_VI_MAC_CMD`.
    ViMac = 0x15,
    /// `FW_VI_RXMODE_CMD`.
    ViRxmode = 0x16,
    /// `FW_VI_ENABLE_CMD`.
    ViEnable = 0x17,
    /// `FW_PORT_CMD`.
    Port = 0x1b,
    /// `FW_ERROR_CMD`.
    Error = 0x80,
}

impl FwOpcode {
    /// Decode an opcode byte; `None` outside the admission set.
    pub fn from_wire(value: u8) -> Option<Self> {
        Some(match value {
            0x03 => Self::Reset,
            0x04 => Self::Hello,
            0x05 => Self::Bye,
            0x06 => Self::Initialize,
            0x07 => Self::CapsConfig,
            0x08 => Self::Params,
            0x09 => Self::Pfvf,
            0x10 => Self::Iq,
            0x12 => Self::EqEth,
            0x14 => Self::Vi,
            0x15 => Self::ViMac,
            0x16 => Self::ViRxmode,
            0x17 => Self::ViEnable,
            0x1b => Self::Port,
            0x80 => Self::Error,
            _ => return None,
        })
    }
}

/// Firmware return values (Linux `enum fw_retval`); the values
/// deliberately mirror errno numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FwRetval {
    /// `FW_SUCCESS`.
    Success = 0,
    /// `FW_EPERM`.
    Perm = 1,
    /// `FW_ENOENT`.
    NoEnt = 2,
    /// `FW_EIO`.
    Io = 5,
    /// `FW_EAGAIN`.
    Again = 11,
    /// `FW_ENOMEM`.
    NoMem = 12,
    /// `FW_EFAULT`.
    Fault = 14,
    /// `FW_EBUSY`.
    Busy = 16,
    /// `FW_EEXIST`.
    Exist = 17,
    /// `FW_ENODEV`.
    NoDev = 19,
    /// `FW_EINVAL`.
    Inval = 22,
    /// `FW_ENOSPC`.
    NoSpc = 28,
    /// `FW_ENOSYS`.
    NoSys = 38,
    /// `FW_ENODATA`.
    NoData = 61,
    /// `FW_EPROTO`.
    Proto = 71,
    /// `FW_ENETDOWN`.
    NetDown = 100,
    /// `FW_ENOBUFS`.
    NoBufs = 105,
    /// `FW_ETIMEDOUT`.
    TimedOut = 110,
    /// `FW_EINPROGRESS`.
    InProgress = 115,
}

impl FwRetval {
    /// Decode a wire return value; `None` for values Linux does
    /// not name in the generic set (SCSI/link-down extensions
    /// above 127 are not admission-relevant).
    pub fn from_wire(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Success,
            1 => Self::Perm,
            2 => Self::NoEnt,
            5 => Self::Io,
            11 => Self::Again,
            12 => Self::NoMem,
            14 => Self::Fault,
            16 => Self::Busy,
            17 => Self::Exist,
            19 => Self::NoDev,
            22 => Self::Inval,
            28 => Self::NoSpc,
            38 => Self::NoSys,
            61 => Self::NoData,
            71 => Self::Proto,
            100 => Self::NetDown,
            105 => Self::NoBufs,
            110 => Self::TimedOut,
            115 => Self::InProgress,
            _ => return None,
        })
    }
}

/// Capability bits (Linux `enum fw_cmd_cap`) negotiated via
/// `FW_CAPS_CONFIG_CMD`; a datapath needs PF + DMAQ + PORT.
pub const CAP_PF: u8 = 0x01;
/// `FW_CMD_CAP_DMAQ` — DMA queue allocation permitted.
pub const CAP_DMAQ: u8 = 0x02;
/// `FW_CMD_CAP_PORT` — port access permitted.
pub const CAP_PORT: u8 = 0x04;
/// `FW_CMD_CAP_PORTPROMISC`.
pub const CAP_PORTPROMISC: u8 = 0x08;
/// `FW_CMD_CAP_PORTSTATS`.
pub const CAP_PORTSTATS: u8 = 0x10;
/// `FW_CMD_CAP_VF`.
pub const CAP_VF: u8 = 0x80;

/// Whether a negotiated capability mask admits a datapath
/// (PF + DMAQ + PORT all granted).
pub const fn caps_admit_datapath(caps: u8) -> bool {
    caps & (CAP_PF | CAP_DMAQ | CAP_PORT) == (CAP_PF | CAP_DMAQ | CAP_PORT)
}

/// Encode the two header words of a firmware command request as
/// big-endian bytes: `op_to_write` = opcode | REQUEST | access
/// bits, `retval_len16` = length in 16-byte units
/// (`FW_LEN16`). `access` is a combination of
/// [`CMD_READ`]/[`CMD_WRITE`]/[`CMD_EXEC`].
pub fn encode_cmd_header(opcode: FwOpcode, access: u32, cmd_len_bytes: usize) -> [u8; 8] {
    let op_to_write = ((opcode as u32) << CMD_OP_SHIFT) | CMD_REQUEST | access;
    let retval_len16 = (cmd_len_bytes / 16) as u32;
    let mut header = [0u8; 8];
    header[0..4].copy_from_slice(&op_to_write.to_be_bytes());
    header[4..8].copy_from_slice(&retval_len16.to_be_bytes());
    header
}

/// Decoded firmware command header words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CmdHeader {
    /// Opcode byte (`FW_CMD_OP_G`).
    pub opcode: u8,
    /// REQUEST bit set (a request, not a response).
    pub request: bool,
    /// READ bit.
    pub read: bool,
    /// WRITE bit.
    pub write: bool,
    /// EXEC bit.
    pub exec: bool,
    /// Return value (`FW_CMD_RETVAL_G`); meaningful on responses.
    pub retval: u8,
    /// Command length in 16-byte units (`FW_CMD_LEN16`).
    pub len16: u8,
}

/// Decode a firmware command header from its 8 big-endian bytes.
pub fn decode_cmd_header(header: &[u8; 8]) -> CmdHeader {
    let op_to_write = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let retval_len16 = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    CmdHeader {
        opcode: (op_to_write >> CMD_OP_SHIFT) as u8,
        request: op_to_write & CMD_REQUEST != 0,
        read: op_to_write & CMD_READ != 0,
        write: op_to_write & CMD_WRITE != 0,
        exec: op_to_write & CMD_EXEC != 0,
        retval: ((retval_len16 >> CMD_RETVAL_SHIFT) & CMD_RETVAL_MASK) as u8,
        len16: (retval_len16 & 0xff) as u8,
    }
}

// ── FW_HELLO_CMD (Linux `struct fw_hello_cmd`, 16 bytes) ───────────

/// `sizeof(struct fw_hello_cmd)`.
pub const HELLO_CMD_LEN: usize = 16;
/// `FW_HELLO_CMD_ERR_F` in `err_to_clearinit`.
pub const HELLO_ERR: u32 = 1 << 31;
/// `FW_HELLO_CMD_INIT_F`: firmware already initialized (by a
/// MASTER function).
pub const HELLO_INIT: u32 = 1 << 30;
/// `FW_HELLO_CMD_CLEARINIT_F`.
pub const HELLO_CLEARINIT: u32 = 1 << 16;
/// `FW_HELLO_CMD_MBMASTER_S`/`_M`: mailbox master function id.
pub const HELLO_MBMASTER_SHIFT: u32 = 24;
/// Mailbox-master field mask after shifting.
pub const HELLO_MBMASTER_MASK: u32 = 0xf;

/// `FW_HELLO_CMD_MASTERDIS_F`: this function cannot be MASTER.
pub const HELLO_MASTERDIS: u32 = 1 << 29;
/// `FW_HELLO_CMD_MASTERFORCE_F`: this function must be MASTER.
pub const HELLO_MASTERFORCE: u32 = 1 << 28;
/// `FW_HELLO_CMD_MBASYNCNOT_S`: async-notification mailbox shift.
pub const HELLO_MBASYNCNOT_SHIFT: u32 = 20;
/// `fw_hello_cmd_stage_os`: the stage Linux reports in HELLO.
pub const HELLO_STAGE_OS: u32 = 0;
/// `FW_HELLO_CMD_STAGE_S`.
pub const HELLO_STAGE_SHIFT: u32 = 17;

/// MASTER negotiation stance for HELLO (Linux `enum dev_master`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MasterStance {
    /// `MASTER_MAY`: become MASTER if nobody else has.
    May,
    /// `MASTER_CANT`: never MASTER (`MASTERDIS`).
    Cant,
    /// `MASTER_MUST`: force MASTER (`MASTERFORCE`, naming our
    /// own mailbox as master).
    Must,
}

/// Encode a `FW_HELLO_CMD` request exactly as Linux
/// `t4_fw_hello`: REQUEST|WRITE header, `err_to_clearinit`
/// carrying the MASTER stance, mailbox-master field (our `mbox`
/// if forcing, else all-ones), async-notification mailbox,
/// stage OS, and `CLEARINIT`. `fwrev` is zero in the request.
pub fn encode_hello(mbox: u8, evt_mbox: u8, stance: MasterStance) -> [u8; HELLO_CMD_LEN] {
    let mut cmd = [0u8; HELLO_CMD_LEN];
    cmd[..8].copy_from_slice(&encode_cmd_header(
        FwOpcode::Hello,
        CMD_WRITE,
        HELLO_CMD_LEN,
    ));
    let mb_master = if stance == MasterStance::Must {
        u32::from(mbox) & HELLO_MBMASTER_MASK
    } else {
        HELLO_MBMASTER_MASK
    };
    let err_to_clearinit = (if stance == MasterStance::Cant {
        HELLO_MASTERDIS
    } else {
        0
    }) | (if stance == MasterStance::Must {
        HELLO_MASTERFORCE
    } else {
        0
    }) | (mb_master << HELLO_MBMASTER_SHIFT)
        | (u32::from(evt_mbox) << HELLO_MBASYNCNOT_SHIFT)
        | (HELLO_STAGE_OS << HELLO_STAGE_SHIFT)
        | HELLO_CLEARINIT;
    cmd[8..12].copy_from_slice(&err_to_clearinit.to_be_bytes());
    cmd
}

/// Parsed `FW_HELLO_CMD` response fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloResp {
    /// Firmware return value from the header.
    pub retval: u8,
    /// `FW_HELLO_CMD_ERR_F` set.
    pub err: bool,
    /// Firmware already initialized (`INIT_F`): another function
    /// is MASTER; this function must not RESET/INITIALIZE.
    pub initialized: bool,
    /// Mailbox master function id.
    pub mb_master: u8,
    /// Firmware revision word as reported.
    pub fwrev: u32,
}

/// Why a HELLO response was refused during admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloError {
    /// Buffer shorter than `fw_hello_cmd`.
    TooShort,
    /// Opcode is not `FW_HELLO_CMD`, or the REQUEST bit is still
    /// set (not a response).
    NotHelloResponse,
    /// Firmware return value is not `FW_SUCCESS`.
    Firmware(u8),
}

/// Parse and validate a `FW_HELLO_CMD` response.
pub fn parse_hello(resp: &[u8]) -> Result<HelloResp, HelloError> {
    if resp.len() < HELLO_CMD_LEN {
        return Err(HelloError::TooShort);
    }
    let header = decode_cmd_header(resp[..8].try_into().unwrap());
    if header.opcode != FwOpcode::Hello as u8 || header.request {
        return Err(HelloError::NotHelloResponse);
    }
    if header.retval != FwRetval::Success as u8 {
        return Err(HelloError::Firmware(header.retval));
    }
    let err_to_clearinit = u32::from_be_bytes([resp[8], resp[9], resp[10], resp[11]]);
    Ok(HelloResp {
        retval: header.retval,
        err: err_to_clearinit & HELLO_ERR != 0,
        initialized: err_to_clearinit & HELLO_INIT != 0,
        mb_master: ((err_to_clearinit >> HELLO_MBMASTER_SHIFT) & HELLO_MBMASTER_MASK) as u8,
        fwrev: u32::from_be_bytes([resp[12], resp[13], resp[14], resp[15]]),
    })
}

#[cfg(feature = "builtin")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_cxgb4_fw_header_codec() -> TestResult {
        let header = encode_cmd_header(FwOpcode::Hello, CMD_WRITE, HELLO_CMD_LEN);
        // op_to_write BE: opcode 0x04, REQUEST|WRITE = 0xa0 in
        // byte 1; len16 = 1.
        if header != [0x04, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01] {
            return TestResult::Fail("cxgb4 FW header encoding wrong");
        }
        let decoded = decode_cmd_header(&header);
        if decoded.opcode != FwOpcode::Hello as u8
            || !decoded.request
            || !decoded.write
            || decoded.read
            || decoded.len16 != 1
        {
            return TestResult::Fail("cxgb4 FW header decode wrong");
        }
        if !caps_admit_datapath(CAP_PF | CAP_DMAQ | CAP_PORT)
            || caps_admit_datapath(CAP_PF | CAP_PORT)
        {
            return TestResult::Fail("cxgb4 caps admission wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/cxgb4", smoke_cxgb4_fw_header_codec);

    fn smoke_cxgb4_hello_parse() -> TestResult {
        // Response: opcode HELLO, no REQUEST, retval SUCCESS,
        // INIT set, mb_master 0, fwrev 0x01020304.
        let mut resp = [0u8; HELLO_CMD_LEN];
        resp[0] = FwOpcode::Hello as u8;
        resp[7] = 1; // len16
        resp[8..12].copy_from_slice(&HELLO_INIT.to_be_bytes());
        resp[12..16].copy_from_slice(&0x0102_0304u32.to_be_bytes());
        let parsed = match parse_hello(&resp) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("cxgb4 HELLO parse refused valid resp"),
        };
        if !parsed.initialized || parsed.err || parsed.fwrev != 0x0102_0304 {
            return TestResult::Fail("cxgb4 HELLO parse wrong");
        }
        // A request echo and a firmware error both refuse.
        if parse_hello(&encode_hello(0, 0, MasterStance::May)) != Err(HelloError::NotHelloResponse)
        {
            return TestResult::Fail("cxgb4 HELLO accepted a request as response");
        }
        let mut failed = resp;
        failed[6] = FwRetval::Busy as u8; // retval byte in retval_len16
        if parse_hello(&failed) != Err(HelloError::Firmware(FwRetval::Busy as u8)) {
            return TestResult::Fail("cxgb4 HELLO accepted firmware error");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/cxgb4", smoke_cxgb4_hello_parse);
}
