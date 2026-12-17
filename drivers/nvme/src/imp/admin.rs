// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NVMe admin-command builders (clean-room).
//!
//! References (public-only):
//! - "NVM Express Base Specification, Revision 2.0c" (Oct 2022) —
//!   NVM Express Inc. Public document. §3.3.3 (SQE layout, 64
//!   bytes), §5.1 (Admin Submission Queue commands), §5.4 (Format
//!   NVM, opcode 0x80, CDW10 layout — LBAF, MSET, PI, PIL, SES),
//!   §5.21 (Sanitize, opcode 0x84, CDW10/11), §5.27 (Get Log Page,
//!   opcode 0x02), §5.31 (Set Features, opcode 0x09; FID 0x1A is
//!   "Boot Partition Write Protection Configuration").
//!   <https://nvmexpress.org/specifications/>
//! - "NVM Command Set Specification, Revision 1.0c" — for SMART /
//!   Health log page (LID 0x02) byte layout.
//!   <https://nvmexpress.org/specifications/>
//!
//! No GPL Linux source consulted.
//!
//! ## SQE layout (Base 2.0c §3.3.3, table 84)
//!
//! 64 bytes, 16 DWORDs:
//!
//! ```text
//!   DWORD 0      CDW0 (opcode | fused | psdt | cid)
//!   DWORD 1      NSID
//!   DWORD 2..3   reserved
//!   DWORD 4..5   MPTR (metadata pointer)
//!   DWORD 6..9   PRP1 / PRP2 (data pointers)
//!   DWORD 10..15 CDW10..CDW15 — command-specific
//! ```

use alloc::vec::Vec;

// ── Admin opcodes (Base 2.0c §5, table 27) ─────────────────────────

pub const OPC_DELETE_IO_SQ: u8 = 0x00;
pub const OPC_CREATE_IO_SQ: u8 = 0x01;
pub const OPC_GET_LOG_PAGE: u8 = 0x02;
pub const OPC_DELETE_IO_CQ: u8 = 0x04;
pub const OPC_CREATE_IO_CQ: u8 = 0x05;
pub const OPC_IDENTIFY: u8 = 0x06;
pub const OPC_ABORT: u8 = 0x08;
pub const OPC_SET_FEATURES: u8 = 0x09;
pub const OPC_GET_FEATURES: u8 = 0x0A;
pub const OPC_ASYNC_EVENT_REQUEST: u8 = 0x0C;
pub const OPC_NAMESPACE_MANAGEMENT: u8 = 0x0D;
pub const OPC_FIRMWARE_COMMIT: u8 = 0x10;
pub const OPC_FIRMWARE_DOWNLOAD: u8 = 0x11;
pub const OPC_DEVICE_SELF_TEST: u8 = 0x14;
pub const OPC_NAMESPACE_ATTACHMENT: u8 = 0x15;
pub const OPC_FORMAT_NVM: u8 = 0x80;
pub const OPC_SECURITY_SEND: u8 = 0x81;
pub const OPC_SECURITY_RECEIVE: u8 = 0x82;
pub const OPC_SANITIZE: u8 = 0x84;
pub const OPC_GET_LBA_STATUS: u8 = 0x86;

// ── Identify CNS values (§5.17, table 138) ─────────────────────────

pub const CNS_NAMESPACE: u8 = 0x00;
pub const CNS_CONTROLLER: u8 = 0x01;
pub const CNS_NAMESPACE_LIST: u8 = 0x02;
pub const CNS_NAMESPACE_DESCRIPTOR_LIST: u8 = 0x03;

// ── Get Log Page Log IDs (§5.16, table 132) ────────────────────────

pub const LID_ERROR_INFO: u8 = 0x01;
pub const LID_SMART_HEALTH: u8 = 0x02;
pub const LID_FW_SLOT: u8 = 0x03;
pub const LID_CHANGED_NAMESPACE_LIST: u8 = 0x04;
pub const LID_COMMANDS_SUPPORTED_AND_EFFECTS: u8 = 0x05;
pub const LID_DEVICE_SELF_TEST: u8 = 0x06;
pub const LID_ANA: u8 = 0x0C;
pub const LID_TELEMETRY_HOST_INITIATED: u8 = 0x07;
pub const LID_TELEMETRY_CONTROLLER_INITIATED: u8 = 0x08;
pub const LID_SANITIZE_STATUS: u8 = 0x81;

// ── Sanitize action codes (§5.21, CDW10 bits 2..0) ─────────────────

pub const SANACT_EXIT_FAILURE_MODE: u8 = 0x01;
pub const SANACT_BLOCK_ERASE: u8 = 0x02;
pub const SANACT_OVERWRITE: u8 = 0x03;
pub const SANACT_CRYPTO_ERASE: u8 = 0x04;

// ── Format NVM Secure-Erase Settings (§5.4, CDW10 bits 11..9) ──────

pub const SES_NO_SECURE_ERASE: u8 = 0x00;
pub const SES_USER_DATA_ERASE: u8 = 0x01;
pub const SES_CRYPTO_ERASE: u8 = 0x02;

// ── Set Features Feature Identifiers (§5.31, table 287) ────────────

pub const FID_ARBITRATION: u8 = 0x01;
pub const FID_POWER_MANAGEMENT: u8 = 0x02;
pub const FID_TEMPERATURE_THRESHOLD: u8 = 0x04;
pub const FID_NUMBER_OF_QUEUES: u8 = 0x07;
pub const FID_INTERRUPT_VECTOR_CONFIG: u8 = 0x09;
pub const FID_WRITE_ATOMICITY_NORMAL: u8 = 0x0A;
pub const FID_ASYNC_EVENT_CONFIG: u8 = 0x0B;
pub const FID_HOST_BEHAVIOR_SUPPORT: u8 = 0x16;
pub const FID_SANITIZE_CONFIG: u8 = 0x17;
pub const FID_BOOT_PARTITION_WRITE_PROTECTION: u8 = 0x1A;

/// Async Event Configuration bitmap bits (NVMe Base Spec 2.0c
/// §5.31, table 295) — the event classes the host asks the
/// controller to report via AER completions. The driver enables
/// SMART/health + namespace-attribute-changed at bring-up (#928);
/// the AER supervisor rescans namespaces on the latter.
pub const AEC_SMART_HEALTH: u32 = 1 << 0;
pub const AEC_NS_ATTR_CHANGED: u32 = 1 << 1;

/// One NVMe Submission Queue Entry — the public-API mirror of the
/// internal `Sqe` struct used by the driver. We keep this in its own
/// type so admin builders compose without touching the driver's
/// private state.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminSqe {
    pub opcode: u8,
    pub fuse: u8,
    pub psdt: u8,
    pub cid: u16,
    pub nsid: u32,
    pub mptr: u64,
    pub prp1: u64,
    pub prp2: u64,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

impl AdminSqe {
    pub fn new(opcode: u8) -> Self {
        Self {
            opcode,
            ..Default::default()
        }
    }

    /// Fluent builder helper: set the command ID.
    pub fn with_cid(mut self, cid: u16) -> Self {
        self.cid = cid;
        self
    }

    /// Encode CDW0 from the (opcode, fuse, psdt, cid) field set per
    /// §3.3.3 Figure 79: CDW0 is `cid<<16 | psdt<<14 | fuse<<8 | opcode`.
    pub fn cdw0(self) -> u32 {
        ((self.cid as u32) << 16)
            | (((self.psdt as u32) & 0x03) << 14)
            | (((self.fuse as u32) & 0x03) << 8)
            | (self.opcode as u32)
    }

    /// Serialise the SQE to its 64-byte wire form (LE), exactly the
    /// bytes the controller DMAs out of the admin SQ.
    pub fn encode(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let dwords: [u32; 16] = [
            self.cdw0(),
            self.nsid,
            0,
            0,
            self.mptr as u32,
            (self.mptr >> 32) as u32,
            self.prp1 as u32,
            (self.prp1 >> 32) as u32,
            self.prp2 as u32,
            (self.prp2 >> 32) as u32,
            self.cdw10,
            self.cdw11,
            self.cdw12,
            self.cdw13,
            self.cdw14,
            self.cdw15,
        ];
        for (i, dw) in dwords.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&dw.to_le_bytes());
        }
        out
    }
}

// ── Specific admin command builders ────────────────────────────────

/// Identify Controller (CNS=0x01).
pub fn identify_controller(cid: u16, prp1: u64) -> AdminSqe {
    AdminSqe {
        opcode: OPC_IDENTIFY,
        cid,
        prp1,
        cdw10: CNS_CONTROLLER as u32,
        ..Default::default()
    }
}

/// Identify Namespace (CNS=0x00). `nsid` selects the namespace.
pub fn identify_namespace(cid: u16, nsid: u32, prp1: u64) -> AdminSqe {
    AdminSqe {
        opcode: OPC_IDENTIFY,
        cid,
        nsid,
        prp1,
        cdw10: CNS_NAMESPACE as u32,
        ..Default::default()
    }
}

/// Format NVM (§5.4). `lbaf` is the Logical Block Format index
/// (0..15), `ses` selects secure-erase behaviour.
pub fn format_nvm(cid: u16, nsid: u32, lbaf: u8, ses: u8) -> AdminSqe {
    let cdw10 = ((ses as u32) & 0x07) << 9 | ((lbaf as u32) & 0x0F);
    AdminSqe {
        opcode: OPC_FORMAT_NVM,
        cid,
        nsid,
        cdw10,
        ..Default::default()
    }
}

/// Sanitize (§5.21). `sanact` selects the action; `ause` (allow
/// unrestricted sanitize exit), `owpass` (overwrite pass count) and
/// `oipbp` (overwrite invert pattern between passes) are §5.21 CDW10
/// bit fields.
pub fn sanitize(
    cid: u16,
    sanact: u8,
    ause: bool,
    owpass: u8,
    oipbp: bool,
    overwrite_pattern: u32,
) -> AdminSqe {
    let mut cdw10 = (sanact as u32) & 0x07;
    if ause {
        cdw10 |= 1 << 3;
    }
    cdw10 |= ((owpass as u32) & 0x0F) << 4;
    if oipbp {
        cdw10 |= 1 << 8;
    }
    AdminSqe {
        opcode: OPC_SANITIZE,
        cid,
        cdw10,
        cdw11: overwrite_pattern,
        ..Default::default()
    }
}

/// Sanitize operation status (SSTAT bits 2:0 of the Sanitize
/// Status log page, LID 0x81). Values match Linux
/// `include/linux/nvme.h` (`NVME_SANITIZE_STATUS_*`); anything
/// else is a reserved value the controller should not report,
/// kept raw rather than guessed at.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SanitizeStatus {
    /// 0: the NVM subsystem has never been sanitized.
    NeverSanitized,
    /// 1: a sanitize operation is in progress.
    InProgress,
    /// 2: the most recent sanitize completed successfully.
    CompletedSuccess,
    /// 3: the most recent sanitize completed with failure.
    CompletedFailed,
    /// Reserved status value, reported verbatim.
    Reserved(u16),
}

/// Decoded Sanitize Status log page (LID 0x81, 512 bytes).
/// Layout matches Linux `struct nvme_sanitize_log_page`
/// (include/linux/nvme.h): SPROG/SSTAT (le16 each), SCDW10,
/// then the estimated-time fields (seconds; 0 = not reported,
/// 0xFFFF_FFFF = no estimate) for block erase, overwrite,
/// crypto erase, and the no-deallocate variants.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SanitizeStatusLog {
    /// SPROG: sanitize progress, 0..=65535 (65535 = complete /
    /// no progress information, per the base spec).
    pub progress: u16,
    /// SSTAT bits 2:0 decoded.
    pub status: SanitizeStatus,
    /// SSTAT raw, for the bits this decode does not name.
    pub sstat_raw: u16,
    /// SCDW10: CDW10 of the most recent Sanitize command.
    pub sanitize_cdw10: u32,
    /// ETBE: estimated time for block erase, seconds.
    pub est_block_erase_s: u32,
    /// ETO: estimated time for overwrite, seconds.
    pub est_overwrite_s: u32,
    /// ETC: estimated time for crypto erase, seconds.
    pub est_crypto_erase_s: u32,
    /// ETEND: estimated time for block erase with No-Deallocate.
    pub est_block_erase_no_dealloc_s: u32,
    /// ETCE: estimated time for crypto erase with No-Deallocate.
    pub est_crypto_erase_no_dealloc_s: u32,
}

impl SanitizeStatusLog {
    /// Decode the first 28 bytes; `None` on a short buffer —
    /// a truncated log must not read as "never sanitized".
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 28 {
            return None;
        }
        let le16 = |o: usize| u16::from_le_bytes([buf[o], buf[o + 1]]);
        let le32 = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
        let sstat_raw = le16(2);
        Some(Self {
            progress: le16(0),
            status: match sstat_raw & 0x07 {
                0 => SanitizeStatus::NeverSanitized,
                1 => SanitizeStatus::InProgress,
                2 => SanitizeStatus::CompletedSuccess,
                3 => SanitizeStatus::CompletedFailed,
                other => SanitizeStatus::Reserved(other),
            },
            sstat_raw,
            sanitize_cdw10: le32(4),
            est_block_erase_s: le32(8),
            est_overwrite_s: le32(12),
            est_crypto_erase_s: le32(16),
            est_block_erase_no_dealloc_s: le32(20),
            est_crypto_erase_no_dealloc_s: le32(24),
        })
    }
}

/// Get Log Page (§5.16). `numd` is "number of dwords - 1" (so a 512
/// byte SMART/Health log requests numd = 127).
pub fn get_log_page(
    cid: u16,
    nsid: u32,
    lid: u8,
    numd: u32,
    prp1: u64,
    log_specific_id: u8,
) -> AdminSqe {
    let numdl = numd & 0xFFFF;
    let numdu = (numd >> 16) & 0xFFFF;
    let cdw10 = ((numdl) << 16) | ((log_specific_id as u32) << 8) | (lid as u32);
    let cdw11 = numdu;
    AdminSqe {
        opcode: OPC_GET_LOG_PAGE,
        cid,
        nsid,
        prp1,
        cdw10,
        cdw11,
        ..Default::default()
    }
}

/// Convenience: SMART/Health log (LID 0x02) for the controller (NSID = 0xFFFF_FFFF),
/// 512-byte payload (`numd = 127`).
pub fn get_smart_log(cid: u16, prp1: u64) -> AdminSqe {
    get_log_page(cid, 0xFFFF_FFFF, LID_SMART_HEALTH, 127, prp1, 0)
}

/// ANA state of one group (Asymmetric Namespace Access log page,
/// LID 0x0C, descriptor byte 16). Values match Linux
/// `include/linux/nvme.h` (`NVME_ANA_*`); anything else is reserved
/// and kept raw rather than guessed at.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AnaState {
    /// 1: optimized — the preferred path for this group.
    Optimized,
    /// 2: non-optimized — accessible, but not preferred.
    NonOptimized,
    /// 3: inaccessible — no I/O through this controller.
    Inaccessible,
    /// 4: persistent loss — inaccessible, and not expected back
    /// without administrative action.
    PersistentLoss,
    /// 5: change — the group is transitioning; re-read the log.
    Change,
    /// Reserved state value, reported verbatim.
    Reserved(u8),
}

impl AnaState {
    /// Whether I/O may be routed through a path in this state
    /// (Linux `nvme_ana_state_is_live`-equivalent for routing:
    /// optimized and non-optimized only).
    pub fn is_accessible(self) -> bool {
        matches!(self, Self::Optimized | Self::NonOptimized)
    }
}

/// One ANA group descriptor: the namespaces sharing an access state
/// through this controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnaGroup {
    /// ANA Group ID (ANAGRPID).
    pub group_id: u32,
    /// This group's change count.
    pub change_count: u64,
    /// Access state through this controller.
    pub state: AnaState,
    /// NSIDs in the group, in log order.
    pub nsids: Vec<u32>,
}

/// Decoded Asymmetric Namespace Access log page (LID 0x0C).
/// Layout matches Linux `struct nvme_ana_rsp_hdr` +
/// `struct nvme_ana_group_desc` (include/linux/nvme.h): a 16-byte
/// header (le64 change count, le16 group count, 6 reserved), then
/// per group a 32-byte descriptor (le32 group id, le32 namespace
/// count, le64 change count, state byte, 15 reserved) followed by
/// that many le32 NSIDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnaLog {
    /// Log-level change count; a host caches the log and re-reads
    /// when an ANA-change AER arrives, comparing this first.
    pub change_count: u64,
    /// Groups in log order.
    pub groups: Vec<AnaGroup>,
}

impl AnaLog {
    /// Decode a whole log buffer. `None` on any truncation — a
    /// short buffer must not read as "no groups" or drop a group's
    /// tail namespaces, either of which would misroute I/O once
    /// multipath consumes this (#3752).
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 16 {
            return None;
        }
        let le16 = |o: usize| u16::from_le_bytes([buf[o], buf[o + 1]]);
        let le32 = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
        let le64 = |o: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[o..o + 8]);
            u64::from_le_bytes(b)
        };
        let change_count = le64(0);
        let ngrps = usize::from(le16(8));
        let mut groups = Vec::new();
        let mut off = 16usize;
        for _ in 0..ngrps {
            if off.checked_add(32)? > buf.len() {
                return None;
            }
            let group_id = le32(off);
            let nnsids = le32(off + 4) as usize;
            let group_change_count = le64(off + 8);
            let state = match buf[off + 16] {
                1 => AnaState::Optimized,
                2 => AnaState::NonOptimized,
                3 => AnaState::Inaccessible,
                4 => AnaState::PersistentLoss,
                5 => AnaState::Change,
                other => AnaState::Reserved(other),
            };
            let nsids_off = off + 32;
            let nsids_end = nsids_off.checked_add(nnsids.checked_mul(4)?)?;
            if nsids_end > buf.len() {
                return None;
            }
            let mut nsids = Vec::with_capacity(nnsids);
            for i in 0..nnsids {
                nsids.push(le32(nsids_off + i * 4));
            }
            groups.push(AnaGroup {
                group_id,
                change_count: group_change_count,
                state,
                nsids,
            });
            off = nsids_end;
        }
        Some(Self {
            change_count,
            groups,
        })
    }

    /// The group (and its state through this controller) owning
    /// `nsid`, if the log lists it.
    pub fn group_for_nsid(&self, nsid: u32) -> Option<&AnaGroup> {
        self.groups.iter().find(|g| g.nsids.contains(&nsid))
    }
}

/// Convenience: ANA log (LID 0x0C) for the controller. `numd` is
/// "number of dwords - 1" for the caller's buffer, as
/// [`get_log_page`]; Linux sizes it from ANAGRPMAX/NN at identify
/// (`nvme_mpath_init_identify`). Decode with [`AnaLog::decode`].
/// Multipath routing over the result stays the #3752 remainder;
/// this is the log read it will consume, gated on
/// `IdentifyControllerData::supports_ana`.
pub fn get_ana_log(cid: u16, prp1: u64, numd: u32) -> AdminSqe {
    get_log_page(cid, 0xFFFF_FFFF, LID_ANA, numd, prp1, 0)
}

/// Convenience: Sanitize Status log (LID 0x81) for the
/// controller, 512-byte payload (`numd = 127`). Decode with
/// [`SanitizeStatusLog::decode`]. Issuing sanitize itself stays
/// gated on the execute/quiesce slice (tracker #3752 remainder
/// 3); this is the status read that slice will poll.
pub fn get_sanitize_status_log(cid: u16, prp1: u64) -> AdminSqe {
    get_log_page(cid, 0xFFFF_FFFF, LID_SANITIZE_STATUS, 127, prp1, 0)
}

/// One Sanitize action (§5.21 SANACT), as a type so a plan cannot
/// carry a reserved action code.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SanitizeAction {
    ExitFailureMode,
    BlockErase,
    Overwrite,
    CryptoErase,
}

impl SanitizeAction {
    pub fn sanact(self) -> u8 {
        match self {
            Self::ExitFailureMode => SANACT_EXIT_FAILURE_MODE,
            Self::BlockErase => SANACT_BLOCK_ERASE,
            Self::Overwrite => SANACT_OVERWRITE,
            Self::CryptoErase => SANACT_CRYPTO_ERASE,
        }
    }

    /// The SANICAP bit advertising this action (bits 2..0: crypto,
    /// block, overwrite). Exit Failure Mode has no capability bit:
    /// it is available exactly when a failure mode exists to exit.
    fn sanicap_bit(self) -> Option<u32> {
        match self {
            Self::ExitFailureMode => None,
            Self::CryptoErase => Some(1 << 0),
            Self::BlockErase => Some(1 << 1),
            Self::Overwrite => Some(1 << 2),
        }
    }
}

/// Why a sanitize plan was refused before any command was built.
/// Each is a state the execute slice must surface, not paper over
/// by issuing the command and letting the controller fail it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SanitizeRefusal {
    /// SANICAP does not advertise the requested action.
    UnsupportedAction,
    /// A sanitize is already in progress; poll the status log.
    InProgress,
    /// The last sanitize failed: only Exit Failure Mode may run.
    FailureMode,
    /// Exit Failure Mode requested with no failure to exit.
    NotInFailureMode,
    /// The status log reported a reserved SSTAT value.
    ReservedStatus,
}

/// A validated Sanitize command plus the controller's own time
/// estimate for it, when the status log reported one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SanitizePlan {
    pub sqe: AdminSqe,
    /// Estimated seconds from the status log's ET* fields; `None`
    /// when the controller reported 0 or 0xFFFF_FFFF (no estimate).
    pub estimate_s: Option<u32>,
}

/// Gate and build a Sanitize command (#3752 remainder 3, the pure
/// half): the action must be SANICAP-advertised, no sanitize may
/// be in progress, a failed sanitize must be exited before any
/// other action, and Exit Failure Mode is refused without a
/// failure. `no_deallocate` sets CDW10 bit 9 (ND: do not
/// deallocate LBAs after the sanitize). Quiesce/execute/sysfs
/// wiring stays the remainder; this is what it will call, so the
/// destructive command can only be built through the gate.
#[allow(clippy::too_many_arguments)]
pub fn plan_sanitize(
    cid: u16,
    id: &IdentifyControllerData,
    status: &SanitizeStatusLog,
    action: SanitizeAction,
    ause: bool,
    owpass: u8,
    oipbp: bool,
    no_deallocate: bool,
    overwrite_pattern: u32,
) -> Result<SanitizePlan, SanitizeRefusal> {
    if let Some(bit) = action.sanicap_bit() {
        if id.sanicap & bit == 0 {
            return Err(SanitizeRefusal::UnsupportedAction);
        }
    }
    match status.status {
        SanitizeStatus::InProgress => return Err(SanitizeRefusal::InProgress),
        SanitizeStatus::Reserved(_) => return Err(SanitizeRefusal::ReservedStatus),
        SanitizeStatus::CompletedFailed => {
            if action != SanitizeAction::ExitFailureMode {
                return Err(SanitizeRefusal::FailureMode);
            }
        }
        SanitizeStatus::NeverSanitized | SanitizeStatus::CompletedSuccess => {
            if action == SanitizeAction::ExitFailureMode {
                return Err(SanitizeRefusal::NotInFailureMode);
            }
        }
    }
    let mut sqe = sanitize(cid, action.sanact(), ause, owpass, oipbp, overwrite_pattern);
    if no_deallocate {
        sqe.cdw10 |= 1 << 9;
    }
    let estimate = match (action, no_deallocate) {
        (SanitizeAction::BlockErase, false) => status.est_block_erase_s,
        (SanitizeAction::BlockErase, true) => status.est_block_erase_no_dealloc_s,
        (SanitizeAction::Overwrite, _) => status.est_overwrite_s,
        (SanitizeAction::CryptoErase, false) => status.est_crypto_erase_s,
        (SanitizeAction::CryptoErase, true) => status.est_crypto_erase_no_dealloc_s,
        (SanitizeAction::ExitFailureMode, _) => 0,
    };
    Ok(SanitizePlan {
        sqe,
        estimate_s: match estimate {
            0 | 0xFFFF_FFFF => None,
            secs => Some(secs),
        },
    })
}

/// Set Features — Boot Partition Write Protection Configuration
/// (FID 0x1A, §5.31). `bpid` selects the boot partition (0 or 1);
/// `bpwps` is the Boot Partition Write Protection State (table 297).
pub fn set_features_boot_partition_wp(cid: u16, bpid: u8, bpwps: u8) -> AdminSqe {
    let cdw10 = FID_BOOT_PARTITION_WRITE_PROTECTION as u32;
    let cdw11 = ((bpid as u32) & 0x07) << 31 | ((bpwps as u32) & 0x07);
    AdminSqe {
        opcode: OPC_SET_FEATURES,
        cid,
        cdw10,
        cdw11,
        ..Default::default()
    }
}

/// Set Features — Number of Queues (FID 0x07, §5.31). `nsqr`/`ncqr`
/// are the host's *requested* count - 1 of I/O submission/completion
/// queues (controller may grant fewer; check the response CDW0).
pub fn set_features_number_of_queues(cid: u16, nsqr: u16, ncqr: u16) -> AdminSqe {
    let cdw11 = ((ncqr as u32) << 16) | (nsqr as u32);
    AdminSqe {
        opcode: OPC_SET_FEATURES,
        cid,
        cdw10: FID_NUMBER_OF_QUEUES as u32,
        cdw11,
        ..Default::default()
    }
}

/// Identify Namespace List (CNS=0x02). Returns up to 1024 NSIDs
/// (4 KiB buffer, 4 bytes per NSID) of active namespaces with NSID
/// > `start_nsid`. Per NVMe Base Spec 2.0c §5.17 (table 143):
///   - CNS=0x02 → Active Namespace ID list
///   - NSID field carries the start-NSID filter (returns NSIDs > filter)
pub fn identify_namespace_list(cid: u16, start_nsid: u32, prp1: u64) -> AdminSqe {
    AdminSqe {
        opcode: OPC_IDENTIFY,
        cid,
        nsid: start_nsid,
        prp1,
        cdw10: CNS_NAMESPACE_LIST as u32,
        ..Default::default()
    }
}

/// Get Features (§5.11, opcode 0x0A). Returns the current value of
/// feature `fid`. `sel` selects which setting to return:
///   - 0x00 = Current (what the controller is using)
///   - 0x01 = Default (factory default)
///   - 0x02 = Saved
///   - 0x03 = Supported Capabilities
///
/// Linux ref: drivers/nvme/host/admin-cmd.c:nvme_get_features
pub fn get_features(cid: u16, fid: u8, sel: u8) -> AdminSqe {
    let cdw10 = ((sel as u32 & 0x07) << 8) | (fid as u32);
    AdminSqe {
        opcode: OPC_GET_FEATURES,
        cid,
        cdw10,
        ..Default::default()
    }
}

/// Set Features — Power Management (FID 0x02, §5.31). `ps` is the
/// desired power state (0 = full performance). `wh` is the workload
/// hint (0 = no hint; values 1..7 are vendor-specific).
///
/// Linux ref: drivers/nvme/host/admin-cmd.c, nvme_set_features
pub fn set_features_power_management(cid: u16, ps: u8, wh: u8) -> AdminSqe {
    let cdw11 = ((wh as u32 & 0x07) << 5) | (ps as u32 & 0x1F);
    AdminSqe {
        opcode: OPC_SET_FEATURES,
        cid,
        cdw10: FID_POWER_MANAGEMENT as u32,
        cdw11,
        ..Default::default()
    }
}

/// Set Features — Async Event Configuration (FID 0x0B, §5.31).
/// `aec` is the AEC bitmap (NVMe 2.0c §5.31 table table 295):
///   - bit 0  = SMART / Health Critical Warnings
///   - bit 1  = Namespace Attribute Changed
///   - bit 2  = Firmware Activation Starting
///   - bit 3  = Telemetry Log Changed
///   - bit 5  = Endurance Group Event Aggregation
///
/// Linux ref: drivers/nvme/host/core.c:nvme_configure_aen
pub fn set_features_async_event_config(cid: u16, aec: u32) -> AdminSqe {
    AdminSqe {
        opcode: OPC_SET_FEATURES,
        cid,
        cdw10: FID_ASYNC_EVENT_CONFIG as u32,
        cdw11: aec,
        ..Default::default()
    }
}

/// Async Event Request (§5.2, opcode 0x0C). No CDW fields beyond the
/// standard header. Submission posts an outstanding request slot; the
/// completion arrives only when an async event fires. Per spec
/// recommendation, the host keeps ≥4 outstanding AERs at all times.
///
/// Completion CDW0 bits (from CQE.cmd_specific):
///   - bits[2:0]  = Async Event Type
///     0x00 = Error status
///     0x01 = SMART / Health status
///     0x02 = Notice
///     0x06 = NVM Command Set specific
///   - bits[15:8] = Async Event Information (event-type specific)
///   - bits[31:24] = Log Page Identifier (which log to read for detail)
///
/// Linux ref: drivers/nvme/host/core.c:nvme_async_event
pub fn async_event_request(cid: u16) -> AdminSqe {
    AdminSqe::new(OPC_ASYNC_EVENT_REQUEST).with_cid(cid)
}

/// Async Event Type "Notice" (CQE CDW0 bits[2:0] == 0x02, §5.2).
pub const AER_TYPE_NOTICE: u32 = 0x02;

/// Notice event information "Namespace Attribute Changed" (CQE
/// CDW0 bits[15:8] == 0x00 with type Notice, §5.2). The namespace
/// set may have grown, shrunk or changed geometry: the host must
/// re-enumerate. Linux `include/linux/nvme.h`:
/// `NVME_AER_NOTICE_NS_CHANGED`.
pub const AER_NOTICE_NS_ATTR_CHANGED: u32 = 0x00;

/// Decode one AER completion word (CQE `cmd_specific`, §5.2 CDW0
/// layout) as "a namespace-change event": type Notice (0x02) with
/// information Namespace Attribute Changed (0x00). Every other
/// combination (error, SMART, firmware activation, telemetry, ...)
/// is a real event for the log, but needs no namespace rescan.
pub fn async_event_is_ns_change(cmd_specific: u32) -> bool {
    (cmd_specific & 0x07) == AER_TYPE_NOTICE
        && ((cmd_specific >> 8) & 0xFF) == AER_NOTICE_NS_ATTR_CHANGED
}

// ── Identify Controller typed decoder ──────────────────────────────

/// Typed, fully-decoded IDENTIFY CONTROLLER data structure.
///
/// Layout per NVMe Base Spec 2.0c §5.17.2.1 (table 111), matching
/// Linux `include/linux/nvme.h` `struct nvme_id_ctrl` field offsets
/// (oacs 256, acl 258, aerl 259, frmw 260, npss 263, apsta 265,
/// sanicap 328, anatt 342, anacap 343, sqes 512, nn 516, oncs 520).
/// Only fields needed for bring-up + diagnostics are named here;
/// the 4 KiB buffer is not kept — callers decode into this struct
/// then drop the DMA buffer.
///
/// Linux ref: drivers/nvme/host/nvme.h:nvme_id_ctrl
#[derive(Clone, Debug)]
pub struct IdentifyControllerData {
    /// Vendor ID (bytes 0..1).
    pub vid: u16,
    /// Subsystem Vendor ID (bytes 2..3).
    pub ssvid: u16,
    /// Serial Number, ASCII space-padded, 20 bytes (bytes 4..23).
    pub sn: [u8; 20],
    /// Model Number, ASCII space-padded, 40 bytes (bytes 24..63).
    pub mn: [u8; 40],
    /// Firmware Revision, ASCII space-padded, 8 bytes (bytes 64..71).
    pub fr: [u8; 8],
    /// Maximum Data Transfer Size — log2 pages, 0 = no limit (byte 77).
    pub mdts: u8,
    /// Controller ID (bytes 78..79).
    pub cntlid: u16,
    /// Optional Admin Command Support bitmap (bytes 256..257).
    /// Bit 0 = Security Send/Receive; bit 1 = Format NVM; bit 2 = FW Activate.
    pub oacs: u16,
    /// Abort Command Limit (byte 258): max concurrent aborts - 1.
    pub acl: u8,
    /// Asynchronous Event Request Limit (byte 259): max in-flight AERs - 1.
    pub aerl: u8,
    /// Firmware Updates (byte 260): slot count + activation sans reset.
    pub frmw: u8,
    /// Number of Power States Supported (byte 263): zero-based count
    /// (NPSS + 1 states, PSD entries at bytes 2048..3071).
    pub npss: u8,
    /// Autonomous Power State Transition Attributes (byte 265):
    /// bit 0 = APST supported (Linux `nvme_id_ctrl.apsta`).
    pub apsta: u8,
    /// Sanitize Capabilities (bytes 328..331): bit 0 = Crypto Erase,
    /// bit 1 = Block Erase, bit 2 = Overwrite (Linux `sanicap`).
    pub sanicap: u32,
    /// ANA Transition Time (byte 342, seconds; 0 = not reported).
    pub anatt: u8,
    /// ANA Capabilities (byte 343): which ANA states the controller
    /// reports; zero = no ANA / no multipath (Linux `anacap`).
    pub anacap: u8,
    /// SQ Entry Size (byte 512): bits[3:0]=min, bits[7:4]=max (log2).
    pub sqes: u8,
    /// CQ Entry Size (byte 513).
    pub cqes: u8,
    /// Number of Namespaces (bytes 516..519).
    pub nn: u32,
    /// Optional NVM Command Support (bytes 520..521): bit 2 = Dataset
    /// Management, bit 3 = Write Zeroes (Linux `oncs`).
    pub oncs: u16,
}

impl IdentifyControllerData {
    /// Decode a 4-KiB IDENTIFY CONTROLLER buffer.
    ///
    /// Returns `None` if `buf` is shorter than the minimum 522 bytes
    /// needed to reach the `oncs` field at offset 520.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 522 {
            return None;
        }
        let mut sn = [0u8; 20];
        let mut mn = [0u8; 40];
        let mut fr = [0u8; 8];
        sn.copy_from_slice(&buf[4..24]);
        mn.copy_from_slice(&buf[24..64]);
        fr.copy_from_slice(&buf[64..72]);
        Some(Self {
            vid: u16::from_le_bytes([buf[0], buf[1]]),
            ssvid: u16::from_le_bytes([buf[2], buf[3]]),
            sn,
            mn,
            fr,
            mdts: buf[77],
            cntlid: u16::from_le_bytes([buf[78], buf[79]]),
            oacs: u16::from_le_bytes([buf[256], buf[257]]),
            acl: buf[258],
            aerl: buf[259],
            frmw: buf[260],
            npss: buf[263],
            apsta: buf[265],
            sanicap: u32::from_le_bytes([buf[328], buf[329], buf[330], buf[331]]),
            anatt: buf[342],
            anacap: buf[343],
            sqes: buf[512],
            cqes: buf[513],
            nn: u32::from_le_bytes([buf[516], buf[517], buf[518], buf[519]]),
            oncs: u16::from_le_bytes([buf[520], buf[521]]),
        })
    }

    /// True if the controller advertises Format NVM support (OACS bit 1).
    pub fn supports_format_nvm(&self) -> bool {
        (self.oacs & (1 << 1)) != 0
    }

    /// True if Autonomous Power State Transitions are supported
    /// (APSTA bit 0; Linux `nvme_configure_apst` gates on this).
    pub fn supports_apst(&self) -> bool {
        self.apsta & 1 != 0
    }

    /// True if any Sanitize action is advertised (SANICAP bits 2..0).
    pub fn supports_sanitize(&self) -> bool {
        self.sanicap & 0x7 != 0
    }

    /// True if Asymmetric Namespace Access is reported (ANACAP != 0;
    /// Linux only enables multipath ANA handling then).
    pub fn supports_ana(&self) -> bool {
        self.anacap != 0
    }
}

/// Encode a minimal IDENTIFY CONTROLLER response buffer for testing.
/// Fields not present in `IdentifyControllerData` remain zero.
pub fn encode_identify_controller(d: &IdentifyControllerData) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; 4096];
    buf[0..2].copy_from_slice(&d.vid.to_le_bytes());
    buf[2..4].copy_from_slice(&d.ssvid.to_le_bytes());
    buf[4..24].copy_from_slice(&d.sn);
    buf[24..64].copy_from_slice(&d.mn);
    buf[64..72].copy_from_slice(&d.fr);
    buf[77] = d.mdts;
    buf[78..80].copy_from_slice(&d.cntlid.to_le_bytes());
    buf[256..258].copy_from_slice(&d.oacs.to_le_bytes());
    buf[258] = d.acl;
    buf[259] = d.aerl;
    buf[260] = d.frmw;
    buf[263] = d.npss;
    buf[265] = d.apsta;
    buf[328..332].copy_from_slice(&d.sanicap.to_le_bytes());
    buf[342] = d.anatt;
    buf[343] = d.anacap;
    buf[512] = d.sqes;
    buf[513] = d.cqes;
    buf[516..520].copy_from_slice(&d.nn.to_le_bytes());
    buf[520..522].copy_from_slice(&d.oncs.to_le_bytes());
    buf
}

// ── Identify Namespace typed decoder ───────────────────────────────

/// One LBA Format entry from the IDENTIFY NAMESPACE LBAF table.
///
/// Each entry is 4 bytes at offset `128 + index * 4`.
/// Layout per NVMe Base Spec 2.0c §5.17.2.1 table 114:
///   - bits[15:0]  = LBADS metadata size in bytes (MS)
///   - bits[23:16] = LBADS: log2(LBA data size in bytes)
///   - bits[25:24] = Relative Performance (0=best)
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LbaFormat {
    /// Metadata size in bytes for this format (often 0).
    pub ms: u16,
    /// log2 of the LBA data size in bytes; data_size = 1 << lbads.
    pub lbads: u8,
    /// Relative performance: 0=best, 3=degraded.
    pub rp: u8,
}

impl LbaFormat {
    /// LBA data size in bytes for this format.
    pub fn lba_bytes(&self) -> u32 {
        if self.lbads == 0 {
            512
        } else {
            1u32 << self.lbads
        }
    }
}

/// Typed IDENTIFY NAMESPACE data structure.
///
/// Layout per NVMe Base Spec 2.0c §5.17.2.1 table 114.
///
/// Linux ref: drivers/nvme/host/nvme.h:nvme_id_ns
#[derive(Clone, Debug, Default)]
pub struct IdentifyNamespaceData {
    /// Namespace Size: total capacity in LBAs (bytes 0..7).
    pub nsze: u64,
    /// Namespace Capacity: max usable LBAs at once (bytes 8..15).
    pub ncap: u64,
    /// Namespace Utilization: currently allocated LBAs (bytes 16..23).
    pub nuse: u64,
    /// Namespace Features (byte 24): bit 0 = thin provisioning.
    pub nsfeat: u8,
    /// Number of LBA Formats (byte 25): number of LBAF entries - 1.
    pub nlbaf: u8,
    /// Formatted LBA Size (byte 26): bits[3:0] = current LBAF index.
    pub flbas: u8,
    /// Metadata Capabilities (byte 27).
    pub mc: u8,
    /// Data Protection Capabilities (byte 28).
    pub dpc: u8,
    /// Data Protection Type Settings (byte 29).
    pub dps: u8,
    /// LBA Format table, up to 16 entries (bytes 128..191).
    pub lbaf: [LbaFormat; 16],
}

impl IdentifyNamespaceData {
    /// Decode a 4-KiB IDENTIFY NAMESPACE buffer.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 192 {
            return None;
        }
        let nsze = u64::from_le_bytes(buf[0..8].try_into().ok()?);
        let ncap = u64::from_le_bytes(buf[8..16].try_into().ok()?);
        let nuse = u64::from_le_bytes(buf[16..24].try_into().ok()?);
        let nlbaf = buf[25];
        let count = (nlbaf as usize + 1).min(16);
        let mut lbaf = [LbaFormat::default(); 16];
        for (i, slot) in lbaf.iter_mut().enumerate().take(count) {
            let off = 128 + i * 4;
            let ms = u16::from_le_bytes([buf[off], buf[off + 1]]);
            let lbads = buf[off + 2];
            let rp = buf[off + 3] & 0x03;
            *slot = LbaFormat { ms, lbads, rp };
        }
        Some(Self {
            nsze,
            ncap,
            nuse,
            nsfeat: buf[24],
            nlbaf,
            flbas: buf[26],
            mc: buf[27],
            dpc: buf[28],
            dps: buf[29],
            lbaf,
        })
    }

    /// The currently-active LBA format index (FLBAS bits[3:0]).
    pub fn active_lbaf_index(&self) -> usize {
        (self.flbas & 0x0F) as usize
    }

    /// LBA size in bytes for the currently-active format.
    pub fn lba_bytes(&self) -> u32 {
        self.lbaf[self.active_lbaf_index()].lba_bytes()
    }
}

/// Encode a minimal IDENTIFY NAMESPACE response buffer for testing.
pub fn encode_identify_namespace(d: &IdentifyNamespaceData) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; 4096];
    buf[0..8].copy_from_slice(&d.nsze.to_le_bytes());
    buf[8..16].copy_from_slice(&d.ncap.to_le_bytes());
    buf[16..24].copy_from_slice(&d.nuse.to_le_bytes());
    buf[24] = d.nsfeat;
    buf[25] = d.nlbaf;
    buf[26] = d.flbas;
    buf[27] = d.mc;
    buf[28] = d.dpc;
    buf[29] = d.dps;
    for i in 0..16 {
        let off = 128 + i * 4;
        buf[off..off + 2].copy_from_slice(&d.lbaf[i].ms.to_le_bytes());
        buf[off + 2] = d.lbaf[i].lbads;
        buf[off + 3] = d.lbaf[i].rp & 0x03;
    }
    buf
}

/// Decoded Async Event completion CDW0 (from CQE.cmd_specific).
///
/// Layout per NVMe Base Spec 2.0c §5.2 table 80:
///   - bits[2:0]   = Async Event Type
///   - bits[15:8]  = Async Event Information
///   - bits[31:24] = Log Page Identifier
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AsyncEventCompletion {
    /// Event type: 0=error, 1=SMART/health, 2=notice, 6=NVM-cmd-set.
    pub event_type: u8,
    /// Event-type–specific information byte.
    pub event_info: u8,
    /// Log Page Identifier — caller should issue Get Log Page for detail.
    pub log_page_id: u8,
}

impl AsyncEventCompletion {
    /// Decode from `CQE.cmd_specific`.
    pub fn from_cdw0(cdw0: u32) -> Self {
        Self {
            event_type: (cdw0 & 0x07) as u8,
            event_info: ((cdw0 >> 8) & 0xFF) as u8,
            log_page_id: ((cdw0 >> 24) & 0xFF) as u8,
        }
    }
}

// ── SMART / Health log decoder (§5.16.1.3 NVM CS 1.0c table 16) ────

/// Selected fields out of the 512-byte SMART/Health log page.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SmartLog {
    /// Critical Warning bitmap (offset 0).
    pub critical_warning: u8,
    /// Composite temperature in Kelvin (offsets 1..3, LE).
    pub composite_temperature_k: u16,
    /// Available spare percentage (offset 3).
    pub available_spare: u8,
    /// Available spare threshold percentage (offset 4).
    pub available_spare_threshold: u8,
    /// Percentage used (offset 5).
    pub percentage_used: u8,
    /// Power on hours — first 8 bytes of a 16-byte field (offset 128).
    pub power_on_hours: u64,
    /// Number of unsafe shutdowns — first 8 bytes (offset 160).
    pub unsafe_shutdowns: u64,
    /// Media + data integrity errors — first 8 bytes (offset 176).
    pub media_errors: u64,
}

impl SmartLog {
    /// Parse a 512-byte SMART/Health log buffer.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 192 {
            return None;
        }
        let composite_temperature_k = u16::from_le_bytes([buf[1], buf[2]]);
        // The integer fields below are 16 bytes wide on the wire; we
        // only surface the lower u64.
        let power_on_hours = u64::from_le_bytes(buf[128..136].try_into().expect("len"));
        let unsafe_shutdowns = u64::from_le_bytes(buf[160..168].try_into().expect("len"));
        let media_errors = u64::from_le_bytes(buf[176..184].try_into().expect("len"));
        Some(Self {
            critical_warning: buf[0],
            composite_temperature_k,
            available_spare: buf[3],
            available_spare_threshold: buf[4],
            percentage_used: buf[5],
            power_on_hours,
            unsafe_shutdowns,
            media_errors,
        })
    }

    /// Convert composite temperature to Celsius (rounded down).
    pub fn composite_temperature_c(self) -> i32 {
        self.composite_temperature_k as i32 - 273
    }
}

/// Build a 512-byte mock SMART/Health page from a SmartLog — useful
/// for round-trip tests when the controller isn't reachable.
pub fn encode_smart_log(s: SmartLog) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; 512];
    buf[0] = s.critical_warning;
    let temp = s.composite_temperature_k.to_le_bytes();
    buf[1] = temp[0];
    buf[2] = temp[1];
    buf[3] = s.available_spare;
    buf[4] = s.available_spare_threshold;
    buf[5] = s.percentage_used;
    buf[128..136].copy_from_slice(&s.power_on_hours.to_le_bytes());
    buf[160..168].copy_from_slice(&s.unsafe_shutdowns.to_le_bytes());
    buf[176..184].copy_from_slice(&s.media_errors.to_le_bytes());
    buf
}

// ── Security Send / Security Receive (NVMe Base 2.0c §5.25 / §5.26) ──

/// TCG Security Protocol identifiers (SECP field, CDW10 bits[31:24]).
///
/// NVMe Base 2.0c §5.25 table 226; TCG Storage Architecture Core Spec v2.01
/// table of Security Protocol assignments.
pub const SECP_DISCOVERY: u8 = 0x00; // Security Protocol Information
pub const SECP_TCG_OPAL: u8 = 0x01; // TCG Opal SSC (and other TCG SSCs)
pub const SECP_TCG_STORAGE: u8 = 0xEA; // TCG Storage Architecture

/// SPSP value for TCG Level 0 Discovery (SECP=0x01, SPSP=0x0001).
///
/// Issuing Security Receive with SECP=SECP_TCG_OPAL and SPSP=SPSP_L0_DISCOVERY
/// fetches the Level 0 Discovery 0 response enumerating supported TCG features.
///
/// Linux ref (GPL-2.0-or-later): block/sed-opal.c:opal_discovery0_step
pub const SPSP_L0_DISCOVERY: u16 = 0x0001;

/// Build a Security Send SQE (opcode 0x81, NVMe Base 2.0c §5.25).
///
/// CDW10 encoding (§5.25 table 226):
///   - bits[31:24] = SECP (Security Protocol)
///   - bits[23:8]  = SPSP (Security Protocol Specific)
///   - bits[7:0]   = reserved/zero
///
/// CDW11 = TL (Transfer Length in bytes of the payload).
/// PRP1 points to the DMA buffer carrying the protocol payload.
///
/// Linux ref (GPL-2.0-or-later): drivers/nvme/host/core.c:nvme_sec_submit —
/// `cmd.common.cdw10 = cpu_to_le32(((u32)secp) << 24 | ((u32)spsp) << 8);`
/// `cmd.common.cdw11 = cpu_to_le32(len);`
pub fn security_send(cid: u16, secp: u8, spsp: u16, tl: u32, prp1: u64) -> AdminSqe {
    let cdw10 = ((secp as u32) << 24) | ((spsp as u32) << 8);
    AdminSqe {
        opcode: OPC_SECURITY_SEND,
        cid,
        prp1,
        cdw10,
        cdw11: tl,
        ..Default::default()
    }
}

/// Build a Security Receive SQE (opcode 0x82, NVMe Base 2.0c §5.26).
///
/// CDW10 / CDW11 shape identical to Security Send; the data buffer direction
/// is reversed — the controller fills it rather than reading from it.
/// CDW11 carries AL (Allocation Length) — max bytes the host accepts.
///
/// Linux ref (GPL-2.0-or-later): drivers/nvme/host/core.c:nvme_sec_submit
pub fn security_receive(cid: u16, secp: u8, spsp: u16, al: u32, prp1: u64) -> AdminSqe {
    let cdw10 = ((secp as u32) << 24) | ((spsp as u32) << 8);
    AdminSqe {
        opcode: OPC_SECURITY_RECEIVE,
        cid,
        prp1,
        cdw10,
        cdw11: al,
        ..Default::default()
    }
}

// ── TCG Opal Level 0 Discovery decoder ──────────────────────────────────

/// Feature code constants from TCG Storage Architecture Core Spec v2.01.
///
/// Linux ref (GPL-2.0-or-later): block/opal_proto.h
pub const FC_TPER: u16 = 0x0001;
pub const FC_LOCKING: u16 = 0x0002;
pub const FC_GEOMETRY: u16 = 0x0003;
pub const FC_ENTERPRISE: u16 = 0x0100;
pub const FC_OPALV100: u16 = 0x0200;
pub const FC_SINGLEUSER: u16 = 0x0201;
pub const FC_DATASTORE: u16 = 0x0202;
pub const FC_OPALV200: u16 = 0x0203;

/// Decoded TCG Opal Level 0 Discovery 0 response.
///
/// Returned by `Controller::discover_opal` after issuing Security Receive
/// (SECP=0x01, SPSP=0x0001). Covers the feature descriptors defined in
/// TCG Opal SSC v2.02 §3.1.1 and TCG Storage Architecture Core Spec
/// v2.01 §3.3.5.
///
/// Linux ref (GPL-2.0-or-later): block/sed-opal.c:opal_discovery0_end,
/// block/opal_proto.h:d0_header / d0_locking_features / d0_tper_features.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpalDiscovery {
    /// Revision from the L0 Discovery header (big-endian u32 at byte 4).
    /// Value 1 per Opal SSC v2.00.100.
    pub revision: u32,

    /// True if TPer feature descriptor (FC_TPER=0x0001) was found.
    pub tper_supported: bool,

    /// True if the TPer supports sync operation (TPer features byte bit 0).
    pub tper_sync: bool,

    /// True if TPer supports async operation (bit 1).
    pub tper_async: bool,

    /// True if the Locking feature descriptor (FC_LOCKING=0x0002) was found.
    pub locking_supported: bool,

    /// True if locking is currently enabled (Locking features byte bit 1).
    pub locking_enabled: bool,

    /// True if the media is currently locked (bit 2).
    pub locked: bool,

    /// True if MBR shadowing is enabled (bit 4).
    pub mbr_enabled: bool,

    /// True if MBR Done flag is set (bit 5).
    pub mbr_done: bool,

    /// True if Single-User Mode feature descriptor (FC_SINGLEUSER=0x0201) was found.
    pub single_user_mode: bool,

    /// Base ComID from the Opal v2.00 feature descriptor (big-endian u16).
    /// Zero if FC_OPALV200 was not present.
    pub opal_v200_base_comid: u16,

    /// Number of ComIDs from the Opal v2.00 descriptor.
    pub opal_v200_num_comids: u16,

    /// Base ComID from the Opal v1.00 feature descriptor (fallback).
    pub opal_v100_base_comid: u16,
}

impl OpalDiscovery {
    /// Parse the TCG Level 0 Discovery 0 buffer returned by Security Receive
    /// (SECP=0x01, SPSP=0x0001).
    ///
    /// Wire layout (all multi-byte fields big-endian per TCG spec):
    ///
    /// ```text
    ///   Offset  Size  Field
    ///   0       4     Length (bytes after the length field)
    ///   4       4     Revision (shall be 1)
    ///   8..48   40    Reserved / vendor-specific
    ///   48+     var   Feature Descriptors:
    ///                   +0  2  Feature Code (BE u16)
    ///                   +2  1  Version|Reserved nibbles
    ///                   +3  1  Length of feature data
    ///                   +4  N  Feature data (BE, feature-specific)
    /// ```
    ///
    /// Returns `None` if `buf` is too short to hold the header.
    ///
    /// Linux ref (GPL-2.0-or-later): block/sed-opal.c:opal_discovery0_end
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 8 {
            return None;
        }
        // Length field = byte count after the 4-byte length field itself.
        let hdr_length = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let revision = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);

        // Descriptor region: starts at byte 48 (after the 48-byte header),
        // ends at byte 4 + hdr_length. Clamp to actual buffer length.
        const HDR_SIZE: usize = 48;
        let end = (4 + hdr_length).min(buf.len());
        if end < HDR_SIZE {
            return Some(OpalDiscovery {
                revision,
                ..Default::default()
            });
        }

        let mut disc = OpalDiscovery {
            revision,
            ..Default::default()
        };

        let mut pos = HDR_SIZE;
        while pos + 4 <= end {
            let code = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let feat_len = buf[pos + 3] as usize;
            let feat_start = pos + 4;
            let feat_end = feat_start + feat_len;
            if feat_end > end {
                break; // truncated descriptor
            }
            let feat = &buf[feat_start..feat_end];

            match code {
                FC_TPER => {
                    // supported_features byte: bit 0 = sync, bit 1 = async.
                    disc.tper_supported = true;
                    if !feat.is_empty() {
                        disc.tper_sync = (feat[0] & (1 << 0)) != 0;
                        disc.tper_async = (feat[0] & (1 << 1)) != 0;
                    }
                }
                FC_LOCKING => {
                    // supported_features: bit 0=LockingSupported, bit 1=LockingEnabled,
                    // bit 2=Locked, bit 4=MBREnabled, bit 5=MBRDone.
                    disc.locking_supported = true;
                    if !feat.is_empty() {
                        disc.locking_enabled = (feat[0] & (1 << 1)) != 0;
                        disc.locked = (feat[0] & (1 << 2)) != 0;
                        disc.mbr_enabled = (feat[0] & (1 << 4)) != 0;
                        disc.mbr_done = (feat[0] & (1 << 5)) != 0;
                    }
                }
                FC_SINGLEUSER => {
                    disc.single_user_mode = true;
                }
                FC_OPALV100 => {
                    if feat.len() >= 2 {
                        disc.opal_v100_base_comid = u16::from_be_bytes([feat[0], feat[1]]);
                    }
                }
                FC_OPALV200 => {
                    // baseComID at feat[0..2], numComIDs at feat[2..4].
                    if feat.len() >= 4 {
                        disc.opal_v200_base_comid = u16::from_be_bytes([feat[0], feat[1]]);
                        disc.opal_v200_num_comids = u16::from_be_bytes([feat[2], feat[3]]);
                    }
                }
                // FC_GEOMETRY, FC_ENTERPRISE, FC_DATASTORE, vendor 0xBFFF..=0xFFFF: ignore.
                _ => {}
            }

            pos = feat_end;
        }

        Some(disc)
    }
}

/// Build a minimal Level 0 Discovery 0 response buffer for testing.
///
/// Produces a valid TCG wire format buffer from `(feature_code, feature_data)`
/// pairs. Suitable for feeding to `OpalDiscovery::parse`.
pub fn encode_opal_discovery(revision: u32, features: &[(u16, &[u8])]) -> Vec<u8> {
    let desc_bytes: usize = features.iter().map(|(_, d)| 4 + d.len()).sum();
    // Length field = bytes after itself = 44 (rest of header) + desc_bytes.
    let hdr_length: u32 = (44 + desc_bytes) as u32;
    let total = 4 + hdr_length as usize;
    let mut buf = alloc::vec![0u8; total];
    buf[0..4].copy_from_slice(&hdr_length.to_be_bytes());
    buf[4..8].copy_from_slice(&revision.to_be_bytes());
    // Bytes 8..48 reserved / vendor-specific — remain zero.
    let mut pos = 48usize;
    for (code, data) in features {
        buf[pos] = ((code >> 8) & 0xFF) as u8;
        buf[pos + 1] = (code & 0xFF) as u8;
        buf[pos + 2] = 0x10; // version=1, reserved nibble=0
        buf[pos + 3] = data.len() as u8;
        buf[pos + 4..pos + 4 + data.len()].copy_from_slice(data);
        pos += 4 + data.len();
    }
    buf
}

// Ungated like the apst/tests_* smokes: `imp` only builds under the
// `builtin` feature, which always deps narf-kernel-test, and this crate
// declares no `kernel-test` feature for a cfg gate to name.
mod sanitize_plan_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn id_with_sanicap(sanicap: u32) -> IdentifyControllerData {
        let mut buf = alloc::vec![0u8; 4096];
        buf[328..332].copy_from_slice(&sanicap.to_le_bytes());
        IdentifyControllerData::parse(&buf).expect("identify buffer")
    }

    fn status(sstat: u16) -> SanitizeStatusLog {
        let mut buf = [0u8; 512];
        buf[2..4].copy_from_slice(&sstat.to_le_bytes());
        buf[8..12].copy_from_slice(&60u32.to_le_bytes()); // ETBE
        buf[24..28].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // ETCE
        SanitizeStatusLog::decode(&buf).expect("status log")
    }

    fn smoke_nvme_sanitize_plan_gate() -> TestResult {
        // Block-erase only controller (SANICAP bit 1), never sanitized.
        let id = id_with_sanicap(1 << 1);
        let plan = plan_sanitize(
            7,
            &id,
            &status(0),
            SanitizeAction::BlockErase,
            false,
            0,
            false,
            true,
            0,
        );
        match plan {
            Ok(p)
                if p.sqe.opcode == OPC_SANITIZE
                    && p.sqe.cdw10 == u32::from(SANACT_BLOCK_ERASE) | (1 << 9)
                    && p.estimate_s.is_none() => {}
            _ => return TestResult::Fail("gated block-erase plan wrong"),
        }
        // Unadvertised action, in-progress, failure-mode and
        // exit-without-failure all refuse before building a command.
        if plan_sanitize(
            7,
            &id,
            &status(0),
            SanitizeAction::CryptoErase,
            false,
            0,
            false,
            false,
            0,
        ) != Err(SanitizeRefusal::UnsupportedAction)
            || plan_sanitize(
                7,
                &id,
                &status(1),
                SanitizeAction::BlockErase,
                false,
                0,
                false,
                false,
                0,
            ) != Err(SanitizeRefusal::InProgress)
            || plan_sanitize(
                7,
                &id,
                &status(3),
                SanitizeAction::BlockErase,
                false,
                0,
                false,
                false,
                0,
            ) != Err(SanitizeRefusal::FailureMode)
            || plan_sanitize(
                7,
                &id,
                &status(2),
                SanitizeAction::ExitFailureMode,
                false,
                0,
                false,
                false,
                0,
            ) != Err(SanitizeRefusal::NotInFailureMode)
        {
            return TestResult::Fail("sanitize gate accepted a refused state");
        }
        // Exit Failure Mode is the one action a failure admits.
        if plan_sanitize(
            7,
            &id,
            &status(3),
            SanitizeAction::ExitFailureMode,
            false,
            0,
            false,
            false,
            0,
        )
        .is_err()
        {
            return TestResult::Fail("exit-failure-mode refused in failure mode");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/nvme/sanitize", smoke_nvme_sanitize_plan_gate);
}
