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

/// The role this function takes after HELLO, decided from the
/// stance it sent and the `INIT` report it got back. Getting
/// this wrong corrupts other functions, so every combination
/// has exactly one outcome and the unsafe ones refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionRole {
    /// Firmware is uninitialized and this function may/must
    /// initialize it: RESET then INITIALIZE are this function's
    /// job (MASTER discipline in the spec).
    Master,
    /// Firmware is already initialized by another MASTER: this
    /// function must never RESET/INITIALIZE, it negotiates caps
    /// and allocates its VI/queues as a SLAVE.
    Slave,
    /// HELLO reported an error, or a `MASTER_MUST` function
    /// found firmware already initialized by someone else:
    /// refuse probe rather than fight for MASTER.
    Refuse,
}

/// Decide the admission role from the HELLO stance/response
/// pair. `err` refuses unconditionally; `initialized` makes
/// every stance a SLAVE except `Must`, which refuses; an
/// uninitialized report with stance `Cant` also refuses — this
/// function cannot initialize firmware and nobody else has, so
/// there is no datapath to admit to yet.
pub fn admission_role(stance: MasterStance, hello: HelloResp) -> AdmissionRole {
    if hello.err {
        return AdmissionRole::Refuse;
    }
    match (stance, hello.initialized) {
        (MasterStance::Must, true) => AdmissionRole::Refuse,
        (_, true) => AdmissionRole::Slave,
        (MasterStance::Cant, false) => AdmissionRole::Refuse,
        (_, false) => AdmissionRole::Master,
    }
}

/// One step of the admission sequence the spec records. RESET /
/// INITIALIZE appear only in the MASTER plan; CAPS_CONFIG gates
/// VI/queue allocation in both plans.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionStep {
    Hello,
    Reset,
    Initialize,
    CapsConfig,
    Params,
    Pfvf,
    ViAlloc,
    QueueAlloc,
    PortConfig,
}

impl AdmissionStep {
    pub const fn opcode(self) -> FwOpcode {
        match self {
            Self::Hello => FwOpcode::Hello,
            Self::Reset => FwOpcode::Reset,
            Self::Initialize => FwOpcode::Initialize,
            Self::CapsConfig => FwOpcode::CapsConfig,
            Self::Params => FwOpcode::Params,
            Self::Pfvf => FwOpcode::Pfvf,
            Self::ViAlloc => FwOpcode::Vi,
            // IQ before EQ_ETH is the allocation order the
            // transport slice follows; the step names the pair.
            Self::QueueAlloc => FwOpcode::Iq,
            Self::PortConfig => FwOpcode::Port,
        }
    }
}

/// The admission order for `role`; `Refuse` yields no plan at
/// all, so the transport slice cannot start HELLO follow-ups on
/// a function admission already rejected.
pub const fn admission_plan(role: AdmissionRole) -> Option<&'static [AdmissionStep]> {
    Some(match role {
        AdmissionRole::Master => &[
            AdmissionStep::Hello,
            AdmissionStep::Reset,
            AdmissionStep::Initialize,
            AdmissionStep::CapsConfig,
            AdmissionStep::Params,
            AdmissionStep::Pfvf,
            AdmissionStep::ViAlloc,
            AdmissionStep::QueueAlloc,
            AdmissionStep::PortConfig,
        ],
        AdmissionRole::Slave => &[
            AdmissionStep::Hello,
            AdmissionStep::CapsConfig,
            AdmissionStep::Params,
            AdmissionStep::Pfvf,
            AdmissionStep::ViAlloc,
            AdmissionStep::QueueAlloc,
            AdmissionStep::PortConfig,
        ],
        AdmissionRole::Refuse => return None,
    })
}

/// Whether the plan may advance past CAPS_CONFIG to VI/queue
/// allocation: only when the negotiated mask admits a datapath
/// (PF + DMAQ + PORT). A partial grant refuses; there is no
/// degraded no-DMAQ datapath.
pub const fn may_allocate(caps: u8) -> bool {
    caps_admit_datapath(caps)
}

/// The unwind for an admission that completed `completed` steps
/// of `role`'s plan: FW_BYE once HELLO succeeded (it releases
/// this function's mailbox/MASTER claim), nothing before that.
/// A SLAVE's BYE never resets firmware other functions use;
/// RESET is never an unwind step. Returns opcodes in execution
/// order in a fixed buffer plus their count.
pub const fn admission_unwind(role: AdmissionRole, completed: usize) -> ([FwOpcode; 1], usize) {
    if !matches!(role, AdmissionRole::Refuse) && completed > 0 {
        ([FwOpcode::Bye], 1)
    } else {
        ([FwOpcode::Bye], 0)
    }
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

    fn smoke_cxgb4_admission_plan() -> TestResult {
        let hello = |err: bool, initialized: bool| HelloResp {
            retval: 0,
            err,
            initialized,
            mb_master: 0,
            fwrev: 0x0102_0304,
        };
        // MASTER discipline: every stance/report pair.
        if admission_role(MasterStance::May, hello(false, false)) != AdmissionRole::Master
            || admission_role(MasterStance::Must, hello(false, false)) != AdmissionRole::Master
            || admission_role(MasterStance::May, hello(false, true)) != AdmissionRole::Slave
            || admission_role(MasterStance::Cant, hello(false, true)) != AdmissionRole::Slave
            || admission_role(MasterStance::Must, hello(false, true)) != AdmissionRole::Refuse
            || admission_role(MasterStance::Cant, hello(false, false)) != AdmissionRole::Refuse
            || admission_role(MasterStance::May, hello(true, false)) != AdmissionRole::Refuse
        {
            return TestResult::Fail("cxgb4 MASTER/SLAVE decision wrong");
        }
        let master = match admission_plan(AdmissionRole::Master) {
            Some(p) => p,
            None => return TestResult::Fail("cxgb4 MASTER plan missing"),
        };
        let slave = match admission_plan(AdmissionRole::Slave) {
            Some(p) => p,
            None => return TestResult::Fail("cxgb4 SLAVE plan missing"),
        };
        if admission_plan(AdmissionRole::Refuse).is_some()
            || master[1].opcode() != FwOpcode::Reset
            || master[2].opcode() != FwOpcode::Initialize
            || slave
                .iter()
                .any(|s| matches!(s, AdmissionStep::Reset | AdmissionStep::Initialize))
            || slave[1].opcode() != FwOpcode::CapsConfig
        {
            return TestResult::Fail("cxgb4 admission plans wrong");
        }
        if !may_allocate(CAP_PF | CAP_DMAQ | CAP_PORT | CAP_VF) || may_allocate(CAP_PF | CAP_PORT) {
            return TestResult::Fail("cxgb4 caps gate wrong");
        }
        if admission_unwind(AdmissionRole::Slave, 0).1 != 0
            || admission_unwind(AdmissionRole::Refuse, 3).1 != 0
        {
            return TestResult::Fail("cxgb4 unwind before HELLO not empty");
        }
        let (steps, n) = admission_unwind(AdmissionRole::Master, 9);
        if steps[..n] != [FwOpcode::Bye] {
            return TestResult::Fail("cxgb4 unwind not BYE");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/cxgb4", smoke_cxgb4_admission_plan);
}

/// SGE queue admission after FW admission: only the MASTER function
/// programs queues, the queue id must exist, the ring is a non-zero power
/// of two, and the doorbell path must be ready. No SGE register constants
/// are invented; probe still refuses.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cxgb4SgeQueueInput {
    /// fw master.
    pub fw_master: bool,
    /// queue id.
    pub queue_id: u32,
    /// queue count.
    pub queue_count: u32,
    /// ring size.
    pub ring_size: u32,
    /// doorbell ready.
    pub doorbell_ready: bool,
}

/// Outcome of the SGE queue programming admission core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cxgb4SgeQueueDecision {
    /// ProgramQueue.
    ProgramQueue,
    /// DeferDoorbell.
    DeferDoorbell,
    /// RefuseSlave.
    RefuseSlave,
    /// RefuseQueue.
    RefuseQueue,
    /// RefuseRingSize.
    RefuseRingSize,
}

/// Decide the cxgb4 sge queue outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_cxgb4_sge_queue(input: Cxgb4SgeQueueInput) -> Cxgb4SgeQueueDecision {
    if !input.fw_master {
        return Cxgb4SgeQueueDecision::RefuseSlave;
    }
    if input.queue_id >= input.queue_count {
        return Cxgb4SgeQueueDecision::RefuseQueue;
    }
    if !input.ring_size.is_power_of_two() {
        return Cxgb4SgeQueueDecision::RefuseRingSize;
    }
    if !input.doorbell_ready {
        return Cxgb4SgeQueueDecision::DeferDoorbell;
    }
    Cxgb4SgeQueueDecision::ProgramQueue
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn cxgb4_sge_queue_decision_code(decision: Cxgb4SgeQueueDecision) -> u32 {
    match decision {
        Cxgb4SgeQueueDecision::ProgramQueue => 0,
        Cxgb4SgeQueueDecision::DeferDoorbell => 1,
        Cxgb4SgeQueueDecision::RefuseSlave => 2,
        Cxgb4SgeQueueDecision::RefuseQueue => 3,
        Cxgb4SgeQueueDecision::RefuseRingSize => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn cxgb4_sge_queue_is_refusal(decision: Cxgb4SgeQueueDecision) -> bool {
    matches!(
        decision,
        Cxgb4SgeQueueDecision::RefuseSlave
            | Cxgb4SgeQueueDecision::RefuseQueue
            | Cxgb4SgeQueueDecision::RefuseRingSize
    )
}

#[cfg(feature = "kernel-test")]
mod cxgb4_sge_queue_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_cxgb4_sge_queue_wave3700() -> TestResult {
        if decide_cxgb4_sge_queue(Cxgb4SgeQueueInput {
            fw_master: false,
            queue_id: 0,
            queue_count: 4,
            ring_size: 1024,
            doorbell_ready: true,
        }) != Cxgb4SgeQueueDecision::RefuseSlave
        {
            return TestResult::Fail("cxgb4-sge-queue decision wrong");
        }
        if decide_cxgb4_sge_queue(Cxgb4SgeQueueInput {
            fw_master: true,
            queue_id: 4,
            queue_count: 4,
            ring_size: 1024,
            doorbell_ready: true,
        }) != Cxgb4SgeQueueDecision::RefuseQueue
        {
            return TestResult::Fail("cxgb4-sge-queue decision wrong");
        }
        if decide_cxgb4_sge_queue(Cxgb4SgeQueueInput {
            fw_master: true,
            queue_id: 0,
            queue_count: 4,
            ring_size: 1000,
            doorbell_ready: true,
        }) != Cxgb4SgeQueueDecision::RefuseRingSize
        {
            return TestResult::Fail("cxgb4-sge-queue decision wrong");
        }
        if decide_cxgb4_sge_queue(Cxgb4SgeQueueInput {
            fw_master: true,
            queue_id: 0,
            queue_count: 4,
            ring_size: 1024,
            doorbell_ready: false,
        }) != Cxgb4SgeQueueDecision::DeferDoorbell
        {
            return TestResult::Fail("cxgb4-sge-queue decision wrong");
        }
        if decide_cxgb4_sge_queue(Cxgb4SgeQueueInput {
            fw_master: true,
            queue_id: 1,
            queue_count: 4,
            ring_size: 1024,
            doorbell_ready: true,
        }) != Cxgb4SgeQueueDecision::ProgramQueue
        {
            return TestResult::Fail("cxgb4-sge-queue decision wrong");
        }
        if cxgb4_sge_queue_decision_code(Cxgb4SgeQueueDecision::ProgramQueue) != 0 {
            return TestResult::Fail("cxgb4-sge-queue decision code wrong");
        }
        if !cxgb4_sge_queue_is_refusal(Cxgb4SgeQueueDecision::RefuseSlave) {
            return TestResult::Fail("cxgb4-sge-queue refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/cxgb4/src", smoke_cxgb4_sge_queue_wave3700);
}

// ── SGE/CPL datapath ring core (#3950) ──────────────────────────────
// Software remainder of the cxgb4 programme: the egress credit ring,
// ingress refill batching and CPL message admission that sit above
// the FW-mailbox admission already in this file. Geometry and frame
// limits are caller-supplied (firmware caps / port config); no SGE
// register offsets or CPL opcode values are invented here, and a
// SLAVE function never posts datapath work (Linux cxgb4: only the
// MASTER owns queue programming).
pub mod datapath_ring {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum PostError {
        /// SLAVE function: datapath belongs to the MASTER.
        Slave,
        /// Frame exceeds the negotiated port MTU budget.
        TooLarge,
        /// No egress credits left; caller must wait for completions.
        NoCredits,
        /// Zero-length frame is never posted.
        Empty,
    }

    /// Egress queue state: `depth` descriptors, one credit each.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct EgressRing {
        depth: u32,
        credits: u32,
        producer: u32,
        master: bool,
    }

    impl EgressRing {
        pub fn new(depth: u32, master: bool) -> Option<Self> {
            if depth == 0 || !depth.is_power_of_two() {
                return None;
            }
            Some(Self {
                depth,
                credits: depth,
                producer: 0,
                master,
            })
        }

        /// Post one frame; returns the descriptor slot used.
        pub fn post(&mut self, frame_len: u32, max_frame: u32) -> Result<u32, PostError> {
            if !self.master {
                return Err(PostError::Slave);
            }
            if frame_len == 0 {
                return Err(PostError::Empty);
            }
            if frame_len > max_frame {
                return Err(PostError::TooLarge);
            }
            if self.credits == 0 {
                return Err(PostError::NoCredits);
            }
            let slot = self.producer;
            self.producer = (self.producer + 1) & (self.depth - 1);
            self.credits -= 1;
            Ok(slot)
        }

        /// Return `n` credits from hardware completions. Over-return
        /// is clamped at depth: a buggy completion count must not
        /// manufacture credits and overrun the ring.
        pub fn complete(&mut self, n: u32) {
            self.credits = core::cmp::min(self.depth, self.credits.saturating_add(n));
        }

        pub fn credits(&self) -> u32 {
            self.credits
        }
    }

    /// Ingress refill: refill in batches once free buffers drop to
    /// the low watermark, never past ring depth.
    pub fn ingress_refill_count(free: u32, depth: u32, batch: u32) -> u32 {
        if depth == 0 || batch == 0 || free >= depth {
            return 0;
        }
        if free > depth / 4 {
            return 0;
        }
        core::cmp::min(batch, depth - free)
    }

    /// CPL RX/TX message admission: the message must fit the posted
    /// buffer, target an existing queue, and (for TX) come from the
    /// MASTER. Lengths are checked before any payload is trusted.
    pub fn cpl_admissible(
        msg_len: u32,
        buffer_len: u32,
        queue: u32,
        queue_count: u32,
        master: bool,
        tx: bool,
    ) -> bool {
        msg_len > 0 && msg_len <= buffer_len && queue < queue_count && (!tx || master)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn egress_credits_wrap_and_clamp() {
            let mut ring = EgressRing::new(4, true).unwrap();
            assert_eq!(ring.post(64, 1518), Ok(0));
            assert_eq!(ring.post(0, 1518), Err(PostError::Empty));
            assert_eq!(ring.post(9000, 1518), Err(PostError::TooLarge));
            assert_eq!(ring.post(64, 1518), Ok(1));
            assert_eq!(ring.post(64, 1518), Ok(2));
            assert_eq!(ring.post(64, 1518), Ok(3));
            assert_eq!(ring.post(64, 1518), Err(PostError::NoCredits));
            ring.complete(2);
            assert_eq!(ring.post(64, 1518), Ok(0));
            ring.complete(99);
            assert_eq!(ring.credits(), 4);
            assert!(EgressRing::new(3, true).is_none());
            let mut slave = EgressRing::new(4, false).unwrap();
            assert_eq!(slave.post(64, 1518), Err(PostError::Slave));
        }
        #[test]
        fn refill_and_cpl_rules() {
            assert_eq!(ingress_refill_count(64, 64, 16), 0);
            assert_eq!(ingress_refill_count(32, 64, 16), 0);
            assert_eq!(ingress_refill_count(8, 64, 16), 16);
            assert_eq!(ingress_refill_count(0, 8, 16), 8);
            assert!(cpl_admissible(64, 2048, 0, 1, true, true));
            assert!(!cpl_admissible(64, 2048, 0, 1, false, true));
            assert!(cpl_admissible(64, 2048, 0, 1, false, false));
            assert!(!cpl_admissible(4096, 2048, 0, 1, true, false));
            assert!(!cpl_admissible(64, 2048, 1, 1, true, false));
            assert!(!cpl_admissible(0, 2048, 0, 1, true, false));
        }
    }
}
