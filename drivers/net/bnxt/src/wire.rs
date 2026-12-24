// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Grounded HWRM admission formats for the Broadcom NetXtreme-C/E
//! (`bnxt`) datapath programme (#3949, slice 1).
//!
//! Every constant and layout here is transcribed from Linux
//! `include/linux/bnxt/hsi.h` (the HWRM hardware/software
//! interface) and the request/response handling in
//! `drivers/net/ethernet/broadcom/bnxt/bnxt_hwrm.c`; the spec in
//! `drivers/net/specification/bnxt.md` attributes each group.
//! Nothing is invented: mailbox doorbell/BAR offsets, ring
//! descriptor formats and VNIC/filter allocation are later slices
//! and are not guessed here.
//!
//! Pure `core` code compiled into **both** builds (built-in and
//! loadable `.ko`), mlx4 shared-engine shape. No I/O, no
//! allocation, not yet wired to probe: probe still refuses
//! honestly (see `bnxt.rs`) until the mailbox transport slice
//! lands. No hardware claim is made — no NetXtreme-C/E is in the
//! recorded fleet.

/// Broadcom PCI vendor id.
pub const PCI_VENDOR_BROADCOM: u16 = 0x14e4;
/// BCM57414 device id — the refusal marker's registered id. The
/// full Linux `bnxt_pci_tbl` is a datapath-slice concern; slice 1
/// does not widen admission beyond the existing match.
pub const PCI_DEVICE_BCM57414: u16 = 0x16d7;

// ── HWRM framing (Linux `hsi.h`: `struct input` / `struct output`) ─

/// `sizeof(struct input)`: `req_type`, `cmpl_ring`, `seq_id`,
/// `target_id` (all `__le16`), `resp_addr` (`__le64`).
pub const INPUT_LEN: usize = 16;
/// `sizeof(struct output)`: `error_code`, `req_type`, `seq_id`,
/// `resp_len` (all `__le16`).
pub const OUTPUT_LEN: usize = 8;
/// `HWRM_MAX_REQ_LEN`: older devices support only 128-byte
/// requests (Linux `BNXT_HWRM_REQ_MAX_SIZE` comment).
pub const MAX_REQ_LEN: usize = 128;
/// `HWRM_MAX_RESP_LEN`.
pub const MAX_RESP_LEN: usize = 704;
/// `HWRM_RESP_VALID_KEY`: value firmware writes to a response's
/// trailing `valid` byte when the response is complete. Linux
/// polls this byte (with `dma_rmb` before reading the rest).
pub const RESP_VALID_KEY: u8 = 1;
/// Default HWRM target: Linux `BNXT_HWRM_TARGET` (`0xffff`,
/// "the function itself") as passed to `bnxt_hwrm_cmd_hdr_init`.
pub const TARGET_DEFAULT: u16 = 0xffff;
/// `HWRM_TARGET_ID_KONG` — the Kong mailbox channel target.
pub const TARGET_KONG: u16 = 0xfff9;
/// `HWRM_TARGET_ID_APE`.
pub const TARGET_APE: u16 = 0xfffa;
/// `HWRM_TARGET_ID_TOOLS`.
pub const TARGET_TOOLS: u16 = 0xfffd;
/// Completion-ring sentinel Linux passes for polled mailbox
/// commands (`cmpl_ring = -1` in `bnxt_hwrm_cmd_hdr_init` calls).
pub const CMPL_RING_NONE: u16 = 0xffff;

/// HWRM request types used by admission/bring-up (Linux
/// `cmd_nums` in `hsi.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum ReqType {
    /// `HWRM_VER_GET` — firmware/interface version negotiation,
    /// the first command Linux sends.
    VerGet = 0x00,
    /// `HWRM_FUNC_RESET`.
    FuncReset = 0x11,
    /// `HWRM_FUNC_QCAPS` — function capabilities (MAC, ring/VNIC
    /// maxima).
    FuncQcaps = 0x15,
    /// `HWRM_FUNC_CFG`.
    FuncCfg = 0x17,
    /// `HWRM_FUNC_DRV_UNRGTR`.
    FuncDrvUnrgtr = 0x1a,
    /// `HWRM_FUNC_DRV_RGTR` — driver registration.
    FuncDrvRgtr = 0x1d,
    /// `HWRM_FUNC_BUF_RGTR` — register the async-event buffer.
    FuncBufRgtr = 0x1f,
    /// `HWRM_VNIC_ALLOC`.
    VnicAlloc = 0x40,
    /// `HWRM_VNIC_FREE`.
    VnicFree = 0x41,
    /// `HWRM_VNIC_CFG`.
    VnicCfg = 0x42,
    /// `HWRM_RING_ALLOC`.
    RingAlloc = 0x50,
    /// `HWRM_RING_FREE`.
    RingFree = 0x51,
}

/// Encode the 16-byte HWRM request header exactly as Linux
/// `bnxt_hwrm_cmd_hdr_init` (all fields little-endian;
/// `resp_addr` is the DMA address firmware writes the response
/// to). `seq_id` is filled by the transport at send time in
/// Linux; here it is an explicit parameter so fixtures pin it.
pub fn encode_input(
    req_type: ReqType,
    cmpl_ring: u16,
    seq_id: u16,
    target_id: u16,
    resp_addr: u64,
) -> [u8; INPUT_LEN] {
    let mut req = [0u8; INPUT_LEN];
    req[0..2].copy_from_slice(&(req_type as u16).to_le_bytes());
    req[2..4].copy_from_slice(&cmpl_ring.to_le_bytes());
    req[4..6].copy_from_slice(&seq_id.to_le_bytes());
    req[6..8].copy_from_slice(&target_id.to_le_bytes());
    req[8..16].copy_from_slice(&resp_addr.to_le_bytes());
    req
}

/// HWRM response error codes (Linux `ret_codes` in `hsi.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum HwrmError {
    /// `HWRM_ERR_CODE_SUCCESS`.
    Success = 0x0,
    /// `HWRM_ERR_CODE_FAIL`.
    Fail = 0x1,
    /// `HWRM_ERR_CODE_INVALID_PARAMS`.
    InvalidParams = 0x2,
    /// `HWRM_ERR_CODE_RESOURCE_ACCESS_DENIED`.
    ResourceAccessDenied = 0x3,
    /// `HWRM_ERR_CODE_RESOURCE_ALLOC_ERROR`.
    ResourceAllocError = 0x4,
    /// `HWRM_ERR_CODE_INVALID_FLAGS`.
    InvalidFlags = 0x5,
    /// `HWRM_ERR_CODE_INVALID_ENABLES`.
    InvalidEnables = 0x6,
    /// `HWRM_ERR_CODE_UNSUPPORTED_TLV`.
    UnsupportedTlv = 0x7,
    /// `HWRM_ERR_CODE_NO_BUFFER`.
    NoBuffer = 0x8,
    /// `HWRM_ERR_CODE_UNSUPPORTED_OPTION_ERR`.
    UnsupportedOption = 0x9,
    /// `HWRM_ERR_CODE_HOT_RESET_PROGRESS`.
    HotResetProgress = 0xa,
    /// `HWRM_ERR_CODE_HOT_RESET_FAIL`.
    HotResetFail = 0xb,
    /// `HWRM_ERR_CODE_HWRM_ERROR`.
    HwrmError = 0xf,
    /// `HWRM_ERR_CODE_BUSY`.
    Busy = 0x10,
    /// `HWRM_ERR_CODE_RESOURCE_LOCKED`.
    ResourceLocked = 0x11,
    /// `HWRM_ERR_CODE_PF_UNAVAILABLE`.
    PfUnavailable = 0x12,
    /// `HWRM_ERR_CODE_ENTITY_NOT_PRESENT`.
    EntityNotPresent = 0x13,
    /// `HWRM_ERR_CODE_UNKNOWN_ERR`.
    Unknown = 0xfffe,
    /// `HWRM_ERR_CODE_CMD_NOT_SUPPORTED`.
    CmdNotSupported = 0xffff,
}

impl HwrmError {
    /// Decode a wire error code; `None` for values Linux does not
    /// name (including the `0x8000` TLV-encapsulated marker, which
    /// is not a plain error).
    pub fn from_wire(value: u16) -> Option<Self> {
        Some(match value {
            0x0 => Self::Success,
            0x1 => Self::Fail,
            0x2 => Self::InvalidParams,
            0x3 => Self::ResourceAccessDenied,
            0x4 => Self::ResourceAllocError,
            0x5 => Self::InvalidFlags,
            0x6 => Self::InvalidEnables,
            0x7 => Self::UnsupportedTlv,
            0x8 => Self::NoBuffer,
            0x9 => Self::UnsupportedOption,
            0xa => Self::HotResetProgress,
            0xb => Self::HotResetFail,
            0xf => Self::HwrmError,
            0x10 => Self::Busy,
            0x11 => Self::ResourceLocked,
            0x12 => Self::PfUnavailable,
            0x13 => Self::EntityNotPresent,
            0xfffe => Self::Unknown,
            0xffff => Self::CmdNotSupported,
            _ => return None,
        })
    }
}

/// Decoded HWRM response header (`struct output`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
    /// Raw `error_code` (decode via [`HwrmError::from_wire`]).
    pub error_code: u16,
    /// Echoed request type.
    pub req_type: u16,
    /// Echoed sequence id.
    pub seq_id: u16,
    /// Response length firmware reports.
    pub resp_len: u16,
}

/// Why a response was refused during admission validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RespError {
    /// Buffer shorter than the response structure.
    TooShort,
    /// Trailing `valid` byte is not [`RESP_VALID_KEY`] — firmware
    /// has not completed (or never wrote) this response.
    NotValid,
    /// Response echoes a different `req_type`/`seq_id` than the
    /// request sent; Linux discards out-of-sequence responses.
    Mismatch,
    /// Firmware reported a non-success `error_code`.
    Firmware(u16),
}

/// Decode and validate a response header against the request that
/// was sent. The caller must have observed the trailing `valid`
/// byte first (Linux polls it, then `dma_rmb`); this function
/// checks identity and error, not completion.
pub fn decode_output(
    resp: &[u8],
    expect_req_type: ReqType,
    expect_seq_id: u16,
) -> Result<Output, RespError> {
    if resp.len() < OUTPUT_LEN {
        return Err(RespError::TooShort);
    }
    let word = |i: usize| u16::from_le_bytes([resp[i], resp[i + 1]]);
    let output = Output {
        error_code: word(0),
        req_type: word(2),
        seq_id: word(4),
        resp_len: word(6),
    };
    if output.req_type != expect_req_type as u16 || output.seq_id != expect_seq_id {
        return Err(RespError::Mismatch);
    }
    if output.error_code != HwrmError::Success as u16 {
        return Err(RespError::Firmware(output.error_code));
    }
    Ok(output)
}

/// Check a response's trailing `valid` byte (last byte of the
/// response structure) the way Linux's polling loop does.
pub fn resp_is_valid(resp: &[u8]) -> bool {
    resp.last() == Some(&RESP_VALID_KEY)
}

// ── HWRM_VER_GET (Linux `hwrm_ver_get_input/output`) ───────────────

/// `sizeof(struct hwrm_ver_get_input)`.
pub const VER_GET_INPUT_LEN: usize = 24;
/// `sizeof(struct hwrm_ver_get_output)`.
pub const VER_GET_OUTPUT_LEN: usize = 176;
/// HWRM interface version this driver speaks
/// (`HWRM_VERSION_MAJOR/MINOR/UPDATE` in Linux `hsi.h` at
/// transcription time; firmware negotiates down via the response
/// fields, Linux `bnxt_hwrm_ver_get`).
pub const HWRM_VERSION: (u8, u8, u8) = (1, 10, 3);
/// `VER_GET_RESP_FLAGS_DEV_NOT_RDY`: firmware not ready; Linux
/// retries VER_GET rather than proceeding.
pub const VER_GET_FLAG_DEV_NOT_RDY: u8 = 0x1;
/// `VER_GET_RESP_DEV_CAPS_CFG_SHORT_CMD_SUPPORTED`.
pub const VER_GET_CAP_SHORT_CMD: u32 = 0x4;
/// `VER_GET_RESP_DEV_CAPS_CFG_SHORT_CMD_REQUIRED`.
pub const VER_GET_CAP_SHORT_CMD_REQUIRED: u32 = 0x8;
/// `VER_GET_RESP_DEV_CAPS_CFG_KONG_MB_CHNL_SUPPORTED`.
pub const VER_GET_CAP_KONG_MB_CHNL: u32 = 0x10;

/// Encode a `HWRM_VER_GET` request: header plus
/// `hwrm_intf_maj/min/upd` (the interface version the driver
/// speaks) and zero padding.
pub fn encode_ver_get(seq_id: u16, resp_addr: u64) -> [u8; VER_GET_INPUT_LEN] {
    let mut req = [0u8; VER_GET_INPUT_LEN];
    req[..INPUT_LEN].copy_from_slice(&encode_input(
        ReqType::VerGet,
        CMPL_RING_NONE,
        seq_id,
        TARGET_DEFAULT,
        resp_addr,
    ));
    req[16] = HWRM_VERSION.0;
    req[17] = HWRM_VERSION.1;
    req[18] = HWRM_VERSION.2;
    req
}

/// Admission-relevant fields of `hwrm_ver_get_output`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerGetResp {
    /// Negotiated HWRM interface version (major, minor, update).
    pub hwrm_intf: (u8, u8, u8),
    /// Firmware version (major, minor, build).
    pub hwrm_fw: (u8, u8, u8),
    /// `dev_caps_cfg` capability bits (`VER_GET_CAP_*`).
    pub dev_caps_cfg: u32,
    /// Chip number.
    pub chip_num: u16,
    /// Maximum request window length firmware accepts.
    pub max_req_win_len: u16,
    /// Maximum response length firmware writes.
    pub max_resp_len: u16,
    /// Default request timeout firmware advertises.
    pub def_req_timeout: u16,
    /// `VER_GET_RESP_FLAGS_*` byte.
    pub flags: u8,
}

impl VerGetResp {
    /// Firmware says it is not ready (`DEV_NOT_RDY`): admission
    /// must retry/refuse, never proceed to FUNC_RESET.
    pub fn dev_not_ready(self) -> bool {
        self.flags & VER_GET_FLAG_DEV_NOT_RDY != 0
    }
}

/// Parse a completed `HWRM_VER_GET` response. Validates the
/// trailing `valid` byte, header identity and error code first;
/// field offsets are `hwrm_ver_get_output` layout.
pub fn parse_ver_get(resp: &[u8], expect_seq_id: u16) -> Result<VerGetResp, RespError> {
    if resp.len() < VER_GET_OUTPUT_LEN {
        return Err(RespError::TooShort);
    }
    if !resp_is_valid(&resp[..VER_GET_OUTPUT_LEN]) {
        return Err(RespError::NotValid);
    }
    decode_output(resp, ReqType::VerGet, expect_seq_id)?;
    let word = |i: usize| u16::from_le_bytes([resp[i], resp[i + 1]]);
    Ok(VerGetResp {
        hwrm_intf: (resp[8], resp[9], resp[10]),
        hwrm_fw: (resp[12], resp[13], resp[14]),
        dev_caps_cfg: u32::from_le_bytes([resp[24], resp[25], resp[26], resp[27]]),
        chip_num: word(112),
        max_req_win_len: word(118),
        max_resp_len: word(120),
        def_req_timeout: word(122),
        flags: resp[124],
    })
}

// ── HWRM_FUNC_RESET / FUNC_QCAPS ───────────────────────────────────

/// `sizeof(struct hwrm_func_reset_input)`.
pub const FUNC_RESET_INPUT_LEN: usize = 24;
/// `FUNC_RESET_REQ_FUNC_RESET_LEVEL_RESETALL`.
pub const RESET_LEVEL_ALL: u8 = 0;
/// `FUNC_RESET_REQ_FUNC_RESET_LEVEL_RESETME` — reset only this
/// function; the level a PF driver uses for itself.
pub const RESET_LEVEL_ME: u8 = 1;
/// `FUNC_RESET_REQ_FUNC_RESET_LEVEL_RESETCHILDREN`.
pub const RESET_LEVEL_CHILDREN: u8 = 2;
/// `FUNC_RESET_REQ_FUNC_RESET_LEVEL_RESETVF`.
pub const RESET_LEVEL_VF: u8 = 3;

/// Encode a `HWRM_FUNC_RESET` request at `level` with no VF id
/// (`enables` = 0, so `vf_id` is ignored by firmware).
pub fn encode_func_reset(seq_id: u16, resp_addr: u64, level: u8) -> [u8; FUNC_RESET_INPUT_LEN] {
    let mut req = [0u8; FUNC_RESET_INPUT_LEN];
    req[..INPUT_LEN].copy_from_slice(&encode_input(
        ReqType::FuncReset,
        CMPL_RING_NONE,
        seq_id,
        TARGET_DEFAULT,
        resp_addr,
    ));
    // enables (le32) at 16 and vf_id (le16) at 20 stay zero.
    req[22] = level;
    req
}

/// Admission-relevant prefix of `hwrm_func_qcaps_output` (the
/// full structure carries many more maxima; slice 1 parses the
/// fields a single-queue-pair datapath admission needs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuncQcaps {
    /// Function id firmware assigned.
    pub fid: u16,
    /// Port id.
    pub port_id: u16,
    /// `FUNC_QCAPS_RESP_FLAGS_*` bits.
    pub flags: u32,
    /// Permanent MAC address.
    pub mac_address: [u8; 6],
    /// Maximum completion rings.
    pub max_cmpl_rings: u16,
    /// Maximum TX rings.
    pub max_tx_rings: u16,
    /// Maximum RX rings.
    pub max_rx_rings: u16,
    /// Maximum VNICs.
    pub max_vnics: u16,
}

/// Byte length needed to parse [`FuncQcaps`] (through
/// `max_vnics` in `hwrm_func_qcaps_output`).
pub const FUNC_QCAPS_PREFIX_LEN: usize = 36;

impl FuncQcaps {
    /// Whether firmware grants at least one TX ring, RX ring,
    /// completion ring and VNIC — the minimum admission for a
    /// polled single-queue-pair datapath. Presence does not prove
    /// allocation will succeed.
    pub fn admits_datapath(self) -> bool {
        self.max_tx_rings > 0
            && self.max_rx_rings > 0
            && self.max_cmpl_rings > 0
            && self.max_vnics > 0
    }
}

/// Parse a `HWRM_FUNC_QCAPS` response prefix. The caller checks
/// the trailing `valid` byte of the full response structure
/// first (its length is firmware-version dependent beyond the
/// prefix); identity/error are validated here.
pub fn parse_func_qcaps(resp: &[u8], expect_seq_id: u16) -> Result<FuncQcaps, RespError> {
    if resp.len() < FUNC_QCAPS_PREFIX_LEN {
        return Err(RespError::TooShort);
    }
    decode_output(resp, ReqType::FuncQcaps, expect_seq_id)?;
    let word = |i: usize| u16::from_le_bytes([resp[i], resp[i + 1]]);
    Ok(FuncQcaps {
        fid: word(8),
        port_id: word(10),
        flags: u32::from_le_bytes([resp[12], resp[13], resp[14], resp[15]]),
        mac_address: [resp[16], resp[17], resp[18], resp[19], resp[20], resp[21]],
        max_cmpl_rings: word(24),
        max_tx_rings: word(26),
        max_rx_rings: word(28),
        max_vnics: word(32),
    })
}

/// Which mailbox channel admission may use, decided from the
/// VER_GET `dev_caps_cfg` bits the spec records. Kong is used
/// only when firmware advertises it; the Chimp channel is the
/// default for parts that do not. This names the channel, it
/// does not transcribe either channel's doorbell layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxChannel {
    Chimp,
    Kong,
}

/// How requests must be framed after VER_GET: parts advertising
/// `SHORT_CMD_REQUIRED` cannot take the long request format, so
/// admission must stop and wait for the short-command transport
/// instead of posting long requests firmware will refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestFraming {
    Long,
    ShortRequired,
}

/// The decision admission makes from one VER_GET response before
/// any further command is posted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// `DEV_NOT_RDY`: retry VER_GET (bounded by the caller) or
    /// refuse probe; never proceed to FUNC_RESET.
    RetryVerGet,
    /// Firmware requires short commands this slice cannot frame;
    /// refuse honestly until that transport lands.
    RefuseShortCmdRequired,
    /// Proceed with FUNC_RESET (RESETME) then FUNC_QCAPS on this
    /// channel/framing.
    Proceed {
        channel: MailboxChannel,
        framing: RequestFraming,
    },
}

/// Decide admission from a parsed VER_GET response. Order
/// matters: not-ready wins over every capability bit, and a
/// short-command requirement refuses even when Kong is offered,
/// because the framing problem is independent of the channel.
pub fn admission_decision(ver: VerGetResp) -> AdmissionDecision {
    if ver.dev_not_ready() {
        return AdmissionDecision::RetryVerGet;
    }
    if ver.dev_caps_cfg & VER_GET_CAP_SHORT_CMD_REQUIRED != 0 {
        return AdmissionDecision::RefuseShortCmdRequired;
    }
    AdmissionDecision::Proceed {
        channel: if ver.dev_caps_cfg & VER_GET_CAP_KONG_MB_CHNL != 0 {
            MailboxChannel::Kong
        } else {
            MailboxChannel::Chimp
        },
        framing: RequestFraming::Long,
    }
}

/// One step of the admission sequence the spec records:
/// VER_GET -> FUNC_RESET -> FUNC_QCAPS, then driver/buffer
/// registration before any VNIC/ring allocation. Allocation
/// steps are named only as the boundary admission must not
/// cross until QCAPS admits a datapath.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionStep {
    VerGet,
    FuncReset,
    FuncQcaps,
    FuncDrvRgtr,
    FuncBufRgtr,
}

impl AdmissionStep {
    pub const fn req_type(self) -> ReqType {
        match self {
            Self::VerGet => ReqType::VerGet,
            Self::FuncReset => ReqType::FuncReset,
            Self::FuncQcaps => ReqType::FuncQcaps,
            Self::FuncDrvRgtr => ReqType::FuncDrvRgtr,
            Self::FuncBufRgtr => ReqType::FuncBufRgtr,
        }
    }
}

/// The full admission order. Registration follows QCAPS: a
/// function firmware will not grant rings/VNICs to must not be
/// registered as a live driver first.
pub const ADMISSION_PLAN: &[AdmissionStep] = &[
    AdmissionStep::VerGet,
    AdmissionStep::FuncReset,
    AdmissionStep::FuncQcaps,
    AdmissionStep::FuncDrvRgtr,
    AdmissionStep::FuncBufRgtr,
];

/// Whether the plan may advance past FUNC_QCAPS to registration:
/// only when QCAPS admits a datapath. A zero in any maximum is a
/// refusal, not a degraded single-queue fallback.
pub fn may_register(qcaps: FuncQcaps) -> bool {
    qcaps.admits_datapath()
}

/// The unwind for an admission that completed `completed` plan
/// steps: driver registration is undone with FUNC_DRV_UNRGTR
/// (which also drops the async-event buffer registration in
/// Linux's teardown order); before registration there is nothing
/// firmware-side to undo — VER_GET/FUNC_RESET/FUNC_QCAPS create
/// no allocation. Returns the request types in execution order
/// in a fixed buffer plus their count.
pub const fn admission_unwind(completed: usize) -> ([ReqType; 1], usize) {
    // Plan indices: VerGet 0, FuncReset 1, FuncQcaps 2,
    // FuncDrvRgtr 3, FuncBufRgtr 4.
    if completed > 3 {
        ([ReqType::FuncDrvUnrgtr], 1)
    } else {
        ([ReqType::FuncDrvUnrgtr], 0)
    }
}

#[cfg(feature = "builtin")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_bnxt_hwrm_framing() -> TestResult {
        let req = encode_ver_get(7, 0x1122_3344_5566_7788);
        // req_type 0, cmpl_ring 0xffff, seq 7, target 0xffff,
        // resp_addr LE, interface version 1.10.3.
        if req[0..2] != [0, 0]
            || req[2..4] != [0xff, 0xff]
            || req[4..6] != [7, 0]
            || req[6..8] != [0xff, 0xff]
            || u64::from_le_bytes(req[8..16].try_into().unwrap()) != 0x1122_3344_5566_7788
            || req[16..19] != [1, 10, 3]
        {
            return TestResult::Fail("bnxt VER_GET encoding wrong");
        }
        let reset = encode_func_reset(8, 0x1000, RESET_LEVEL_ME);
        if u16::from_le_bytes([reset[0], reset[1]]) != ReqType::FuncReset as u16
            || reset[22] != RESET_LEVEL_ME
        {
            return TestResult::Fail("bnxt FUNC_RESET encoding wrong");
        }
        if HwrmError::from_wire(0xffff) != Some(HwrmError::CmdNotSupported)
            || HwrmError::from_wire(0x8000).is_some()
        {
            return TestResult::Fail("bnxt HWRM error decode wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/bnxt", smoke_bnxt_hwrm_framing);

    fn smoke_bnxt_ver_get_parse() -> TestResult {
        let mut resp = [0u8; VER_GET_OUTPUT_LEN];
        // error 0, req_type 0, seq 7, resp_len 176.
        resp[4..6].copy_from_slice(&7u16.to_le_bytes());
        resp[6..8].copy_from_slice(&(VER_GET_OUTPUT_LEN as u16).to_le_bytes());
        resp[8..11].copy_from_slice(&[1, 10, 3]);
        resp[12..15].copy_from_slice(&[220, 1, 2]);
        resp[24..28].copy_from_slice(&VER_GET_CAP_KONG_MB_CHNL.to_le_bytes());
        resp[112..114].copy_from_slice(&0x5741u16.to_le_bytes());
        resp[118..120].copy_from_slice(&128u16.to_le_bytes());
        resp[120..122].copy_from_slice(&704u16.to_le_bytes());
        resp[VER_GET_OUTPUT_LEN - 1] = RESP_VALID_KEY;
        let parsed = match parse_ver_get(&resp, 7) {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("bnxt VER_GET parse refused valid resp"),
        };
        if parsed.hwrm_intf != (1, 10, 3) || parsed.max_req_win_len != 128 || parsed.dev_not_ready()
        {
            return TestResult::Fail("bnxt VER_GET parse wrong");
        }
        // Stale seq, missing valid byte, and firmware error refuse.
        if parse_ver_get(&resp, 8) != Err(RespError::Mismatch) {
            return TestResult::Fail("bnxt VER_GET accepted stale seq");
        }
        let mut invalid = resp;
        invalid[VER_GET_OUTPUT_LEN - 1] = 0;
        if parse_ver_get(&invalid, 7) != Err(RespError::NotValid) {
            return TestResult::Fail("bnxt VER_GET accepted invalid resp");
        }
        let mut failed = resp;
        failed[0..2].copy_from_slice(&(HwrmError::Busy as u16).to_le_bytes());
        if parse_ver_get(&failed, 7) != Err(RespError::Firmware(HwrmError::Busy as u16)) {
            return TestResult::Fail("bnxt VER_GET accepted firmware error");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/bnxt", smoke_bnxt_ver_get_parse);

    fn smoke_bnxt_func_qcaps_parse() -> TestResult {
        let mut resp = [0u8; FUNC_QCAPS_PREFIX_LEN];
        resp[2..4].copy_from_slice(&(ReqType::FuncQcaps as u16).to_le_bytes());
        resp[4..6].copy_from_slice(&9u16.to_le_bytes());
        resp[8..10].copy_from_slice(&3u16.to_le_bytes());
        resp[16..22].copy_from_slice(&[0x00, 0x0a, 0xf7, 0x01, 0x02, 0x03]);
        resp[24..26].copy_from_slice(&16u16.to_le_bytes());
        resp[26..28].copy_from_slice(&16u16.to_le_bytes());
        resp[28..30].copy_from_slice(&16u16.to_le_bytes());
        resp[32..34].copy_from_slice(&4u16.to_le_bytes());
        let qcaps = match parse_func_qcaps(&resp, 9) {
            Ok(q) => q,
            Err(_) => return TestResult::Fail("bnxt FUNC_QCAPS parse refused"),
        };
        if !qcaps.admits_datapath() || qcaps.mac_address[2] != 0xf7 || qcaps.fid != 3 {
            return TestResult::Fail("bnxt FUNC_QCAPS parse wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/bnxt", smoke_bnxt_func_qcaps_parse);

    fn smoke_bnxt_admission_plan() -> TestResult {
        let ver = |caps: u32, flags: u8| VerGetResp {
            hwrm_intf: (1, 10, 3),
            hwrm_fw: (220, 1, 2),
            dev_caps_cfg: caps,
            chip_num: 0x5741,
            max_req_win_len: 128,
            max_resp_len: 704,
            def_req_timeout: 0,
            flags,
        };
        // DEV_NOT_RDY wins over every capability bit.
        if admission_decision(ver(VER_GET_CAP_KONG_MB_CHNL, VER_GET_FLAG_DEV_NOT_RDY))
            != AdmissionDecision::RetryVerGet
        {
            return TestResult::Fail("bnxt DEV_NOT_RDY not retry");
        }
        // Short-command-required refuses even with Kong offered.
        if admission_decision(ver(
            VER_GET_CAP_SHORT_CMD_REQUIRED | VER_GET_CAP_KONG_MB_CHNL,
            0,
        )) != AdmissionDecision::RefuseShortCmdRequired
        {
            return TestResult::Fail("bnxt short-cmd-required not refused");
        }
        if admission_decision(ver(VER_GET_CAP_KONG_MB_CHNL, 0))
            != (AdmissionDecision::Proceed {
                channel: MailboxChannel::Kong,
                framing: RequestFraming::Long,
            })
            || admission_decision(ver(0, 0))
                != (AdmissionDecision::Proceed {
                    channel: MailboxChannel::Chimp,
                    framing: RequestFraming::Long,
                })
        {
            return TestResult::Fail("bnxt channel decision wrong");
        }
        if ADMISSION_PLAN.len() != 5
            || ADMISSION_PLAN[0].req_type() != ReqType::VerGet
            || ADMISSION_PLAN[2].req_type() != ReqType::FuncQcaps
            || ADMISSION_PLAN[4].req_type() != ReqType::FuncBufRgtr
        {
            return TestResult::Fail("bnxt admission order wrong");
        }
        let qcaps = FuncQcaps {
            fid: 3,
            port_id: 0,
            flags: 0,
            mac_address: [0, 0x0a, 0xf7, 1, 2, 3],
            max_cmpl_rings: 16,
            max_tx_rings: 16,
            max_rx_rings: 16,
            max_vnics: 4,
        };
        if !may_register(qcaps)
            || may_register(FuncQcaps {
                max_vnics: 0,
                ..qcaps
            })
        {
            return TestResult::Fail("bnxt register gate wrong");
        }
        // Nothing to undo before registration; UNRGTR after it.
        if admission_unwind(3).1 != 0 {
            return TestResult::Fail("bnxt unwind before register not empty");
        }
        let (steps, n) = admission_unwind(5);
        if steps[..n] != [ReqType::FuncDrvUnrgtr] {
            return TestResult::Fail("bnxt unwind after register wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/bnxt", smoke_bnxt_admission_plan);
}

/// HWRM reply-wait decision over the slice-1 wire codecs: a not-ready
/// channel defers, no outstanding command is idle, a sequence mismatch is a
/// channel error, and exceeding the timeout escalates to channel reset
/// instead of waiting forever. No mailbox constants are invented.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BnxtHwrmTimeoutInput {
    /// channel ready.
    pub channel_ready: bool,
    /// outstanding.
    pub outstanding: u32,
    /// seq matches.
    pub seq_matches: bool,
    /// elapsed ms.
    pub elapsed_ms: u64,
    /// timeout ms.
    pub timeout_ms: u64,
}

/// Outcome of the HWRM reply wait decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BnxtHwrmTimeoutDecision {
    /// WaitReply.
    WaitReply,
    /// Idle.
    Idle,
    /// DeferChannel.
    DeferChannel,
    /// ResetChannel.
    ResetChannel,
    /// RefuseSeqMismatch.
    RefuseSeqMismatch,
}

/// Decide the bnxt hwrm timeout outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_bnxt_hwrm_timeout(input: BnxtHwrmTimeoutInput) -> BnxtHwrmTimeoutDecision {
    if !input.channel_ready {
        return BnxtHwrmTimeoutDecision::DeferChannel;
    }
    if input.outstanding == 0 {
        return BnxtHwrmTimeoutDecision::Idle;
    }
    if !input.seq_matches {
        return BnxtHwrmTimeoutDecision::RefuseSeqMismatch;
    }
    if input.elapsed_ms > input.timeout_ms {
        return BnxtHwrmTimeoutDecision::ResetChannel;
    }
    BnxtHwrmTimeoutDecision::WaitReply
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn bnxt_hwrm_timeout_decision_code(decision: BnxtHwrmTimeoutDecision) -> u32 {
    match decision {
        BnxtHwrmTimeoutDecision::WaitReply => 0,
        BnxtHwrmTimeoutDecision::Idle => 1,
        BnxtHwrmTimeoutDecision::DeferChannel => 2,
        BnxtHwrmTimeoutDecision::ResetChannel => 3,
        BnxtHwrmTimeoutDecision::RefuseSeqMismatch => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn bnxt_hwrm_timeout_is_refusal(decision: BnxtHwrmTimeoutDecision) -> bool {
    matches!(decision, BnxtHwrmTimeoutDecision::RefuseSeqMismatch)
}

#[cfg(feature = "kernel-test")]
mod bnxt_hwrm_timeout_wave3700_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_bnxt_hwrm_timeout_wave3700() -> TestResult {
        if decide_bnxt_hwrm_timeout(BnxtHwrmTimeoutInput {
            channel_ready: false,
            outstanding: 1,
            seq_matches: true,
            elapsed_ms: 0,
            timeout_ms: 1000,
        }) != BnxtHwrmTimeoutDecision::DeferChannel
        {
            return TestResult::Fail("bnxt-hwrm-timeout decision wrong");
        }
        if decide_bnxt_hwrm_timeout(BnxtHwrmTimeoutInput {
            channel_ready: true,
            outstanding: 0,
            seq_matches: true,
            elapsed_ms: 0,
            timeout_ms: 1000,
        }) != BnxtHwrmTimeoutDecision::Idle
        {
            return TestResult::Fail("bnxt-hwrm-timeout decision wrong");
        }
        if decide_bnxt_hwrm_timeout(BnxtHwrmTimeoutInput {
            channel_ready: true,
            outstanding: 1,
            seq_matches: false,
            elapsed_ms: 0,
            timeout_ms: 1000,
        }) != BnxtHwrmTimeoutDecision::RefuseSeqMismatch
        {
            return TestResult::Fail("bnxt-hwrm-timeout decision wrong");
        }
        if decide_bnxt_hwrm_timeout(BnxtHwrmTimeoutInput {
            channel_ready: true,
            outstanding: 1,
            seq_matches: true,
            elapsed_ms: 2000,
            timeout_ms: 1000,
        }) != BnxtHwrmTimeoutDecision::ResetChannel
        {
            return TestResult::Fail("bnxt-hwrm-timeout decision wrong");
        }
        if decide_bnxt_hwrm_timeout(BnxtHwrmTimeoutInput {
            channel_ready: true,
            outstanding: 1,
            seq_matches: true,
            elapsed_ms: 10,
            timeout_ms: 1000,
        }) != BnxtHwrmTimeoutDecision::WaitReply
        {
            return TestResult::Fail("bnxt-hwrm-timeout decision wrong");
        }
        if bnxt_hwrm_timeout_decision_code(BnxtHwrmTimeoutDecision::WaitReply) != 0 {
            return TestResult::Fail("bnxt-hwrm-timeout decision code wrong");
        }
        if !bnxt_hwrm_timeout_is_refusal(BnxtHwrmTimeoutDecision::RefuseSeqMismatch) {
            return TestResult::Fail("bnxt-hwrm-timeout refusal class wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/bnxt/src", smoke_bnxt_hwrm_timeout_wave3700);
}

// ── HWRM datapath allocation plan (#3949) ───────────────────────────
// Software remainder of the bnxt programme: vnic/ring/filter
// allocation admitted against firmware-reported caps (FUNC_QCAPS
// values supplied by the caller — no HWRM field offsets or doorbell
// constants invented here), completion-ring sizing, and the unwind
// order when allocation fails part-way. Linux bnxt frees in exact
// reverse order of allocation; a partial vnic is never published.
pub mod datapath_plan {
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Caps {
        pub max_vnics: u32,
        pub max_tx_rings: u32,
        pub max_rx_rings: u32,
        pub max_filters: u32,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Request {
        pub vnics: u32,
        pub tx_rings: u32,
        pub rx_rings: u32,
        pub filters: u32,
        pub tx_depth: u32,
        pub rx_depth: u32,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum PlanError {
        NoVnic,
        OverCaps,
        BadDepth,
        NoFilters,
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct Plan {
        pub vnics: u32,
        pub tx_rings: u32,
        pub rx_rings: u32,
        pub filters: u32,
        /// One completion ring per TX+RX pair must hold every
        /// in-flight descriptor: depth is the sum, rounded up to a
        /// power of two for index masking.
        pub completion_depth: u32,
    }

    pub fn plan(caps: Caps, req: Request) -> Result<Plan, PlanError> {
        if req.vnics == 0 || req.tx_rings == 0 || req.rx_rings == 0 {
            return Err(PlanError::NoVnic);
        }
        if req.filters == 0 {
            return Err(PlanError::NoFilters);
        }
        if !req.tx_depth.is_power_of_two() || !req.rx_depth.is_power_of_two() {
            return Err(PlanError::BadDepth);
        }
        if req.vnics > caps.max_vnics
            || req.tx_rings > caps.max_tx_rings
            || req.rx_rings > caps.max_rx_rings
            || req.filters > caps.max_filters
        {
            return Err(PlanError::OverCaps);
        }
        let want = req.tx_depth.saturating_add(req.rx_depth);
        let completion_depth = want.next_power_of_two();
        Ok(Plan {
            vnics: req.vnics,
            tx_rings: req.tx_rings,
            rx_rings: req.rx_rings,
            filters: req.filters,
            completion_depth,
        })
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum AllocStep {
        Vnic,
        TxRings,
        RxRings,
        CompletionRings,
        Filters,
        Publish,
    }

    /// Allocation order; unwind is its exact reverse, and Publish is
    /// last so a failed allocation never exposes a half-built vnic.
    pub fn alloc_order() -> [AllocStep; 6] {
        [
            AllocStep::Vnic,
            AllocStep::TxRings,
            AllocStep::RxRings,
            AllocStep::CompletionRings,
            AllocStep::Filters,
            AllocStep::Publish,
        ]
    }

    pub fn unwind_order(failed_at: AllocStep) -> [Option<AllocStep>; 6] {
        let order = alloc_order();
        let mut out = [None; 6];
        let mut n = 0;
        // Steps completed before the failure, in reverse order.
        let mut completed = false;
        for step in order.iter().rev() {
            if *step == failed_at {
                completed = true;
                continue;
            }
            if completed && *step != AllocStep::Publish {
                out[n] = Some(*step);
                n += 1;
            }
        }
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        fn caps() -> Caps {
            Caps {
                max_vnics: 4,
                max_tx_rings: 8,
                max_rx_rings: 8,
                max_filters: 64,
            }
        }
        fn req() -> Request {
            Request {
                vnics: 1,
                tx_rings: 1,
                rx_rings: 1,
                filters: 2,
                tx_depth: 512,
                rx_depth: 512,
            }
        }
        #[test]
        fn plan_admission() {
            assert_eq!(plan(caps(), req()).unwrap().completion_depth, 1024);
            let mut r = req();
            r.vnics = 0;
            assert_eq!(plan(caps(), r), Err(PlanError::NoVnic));
            r = req();
            r.filters = 0;
            assert_eq!(plan(caps(), r), Err(PlanError::NoFilters));
            r = req();
            r.tx_depth = 500;
            assert_eq!(plan(caps(), r), Err(PlanError::BadDepth));
            r = req();
            r.rx_rings = 9;
            assert_eq!(plan(caps(), r), Err(PlanError::OverCaps));
        }
        #[test]
        fn unwind_is_reverse_without_publish() {
            assert_eq!(alloc_order()[5], AllocStep::Publish);
            let u = unwind_order(AllocStep::Filters);
            assert_eq!(u[0], Some(AllocStep::CompletionRings));
            assert_eq!(u[1], Some(AllocStep::RxRings));
            assert_eq!(u[2], Some(AllocStep::TxRings));
            assert_eq!(u[3], Some(AllocStep::Vnic));
            assert_eq!(u[4], None);
            assert_eq!(unwind_order(AllocStep::Vnic), [None; 6]);
        }
    }
}
