// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Vendor Defined Messages + DisplayPort Alt Mode (clean-room).
//!
//! Specs:
//! - USB Power Delivery 3.1 §6.4.4 (Vendor Defined Message). Public
//!   USB-IF document.
//!   <https://www.usb.org/document-library/usb-power-delivery>
//! - VESA DisplayPort Alt Mode on USB Type-C Standard, Version 2.0.
//!   Public VESA document.
//!   <https://vesa.org/vesa-standards/>
//!
//! Linux ref: `drivers/usb/typec/altmodes/displayport.c`
//! (`dp_altmode_work`, `_vdm`, `_attention`, `_status_update`,
//! `_configure`) and `include/linux/usb/typec_dp.h` (`DP_CMD_*`,
//! `DP_CAP_*`, `DP_STATUS_*`, `DP_CONF_*`) for the command numbers,
//! VDO bit layouts and the Enter -> Status Update -> Configure
//! sequence below.
//!
//! ## VDM Header (USB-PD §6.4.4.1)
//!
//! 32-bit Data Object whose bit layout is:
//!
//! ```text
//!   31..16: SVID (16-bit Standard or Vendor ID)
//!   15:     VDM Type (0=Unstructured, 1=Structured)
//!   14..13: Structured VDM Version (00=1.0, 01=2.0)
//!   12..11: Reserved
//!   10..8:  Object Position (1..7, 0 reserved)
//!   7..6:   Command Type (00=REQ, 01=ACK, 10=NAK, 11=BUSY)
//!   5:      Reserved
//!   4..0:   Command (1=DiscIdentity, 2=DiscSVIDs, 3=DiscModes,
//!                    4=EnterMode, 5=ExitMode, 6=Attention)
//! ```
//!
//! ## DisplayPort Alt Mode (VESA DP Alt 2.0)
//!
//! DP uses SVID 0xFF01. The vendor commands are
//! `DP_CMD_STATUS_UPDATE = VDO_CMD_VENDOR(0) = 16` and
//! `DP_CMD_CONFIGURE = VDO_CMD_VENDOR(1) = 17` — not Attention (6),
//! which the partner uses to report status changes (HPD) unsolicited.
//! After Enter Mode the DFP sends Status Update, then Configure:
//!
//! - DP_Status VDO (bits 0..1 = Connection, bit 2 = Power Low,
//!   bit 3 = Enabled, bit 4 = Prefer Multi-Function, bit 5 = Switch
//!   to USB, bit 6 = Exit DP Mode, bit 7 = HPD State, bit 8 = IRQ
//!   HPD). There is no link-training-request bit in this VDO;
//!   IRQ_HPD is the re-detect / retrain trigger.
//! - DP_Configure VDO (bits 0..1 = Currently: 0=USB, 1=UFP_U as
//!   DFP_D, 2=UFP_U as UFP_D; bits 2..5 = DP Signalling; bits 8..15 =
//!   the single Pin Assignment bitmap field).

use alloc::vec::Vec;

use super::message::EnterUsbDataObject;

// ── SVIDs ──────────────────────────────────────────────────────────

/// USB-IF Standard ID (used by Discover Identity).
pub const SVID_PD: u16 = 0xFF00;
/// VESA DisplayPort Alt Mode SVID.
pub const SVID_DISPLAYPORT: u16 = 0xFF01;

// ── VDM Type / Version ─────────────────────────────────────────────

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VdmType {
    Unstructured = 0,
    Structured = 1,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StructuredVdmVersion {
    V1_0 = 0b00,
    V2_0 = 0b01,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CommandType {
    Req = 0b00,
    Ack = 0b01,
    Nak = 0b10,
    Busy = 0b11,
}

impl CommandType {
    pub fn from_bits(b: u8) -> Self {
        match b & 0x3 {
            0b01 => CommandType::Ack,
            0b10 => CommandType::Nak,
            0b11 => CommandType::Busy,
            _ => CommandType::Req,
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VdmCommand {
    DiscoverIdentity = 1,
    DiscoverSvids = 2,
    DiscoverModes = 3,
    EnterMode = 4,
    ExitMode = 5,
    Attention = 6,
    /// `DP_CMD_STATUS_UPDATE` (`VDO_CMD_VENDOR(0)`), SVID 0xFF01 only.
    DpStatusUpdate = 16,
    /// `DP_CMD_CONFIGURE` (`VDO_CMD_VENDOR(1)`), SVID 0xFF01 only.
    DpConfigure = 17,
}

impl VdmCommand {
    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b & 0x1F {
            1 => Self::DiscoverIdentity,
            2 => Self::DiscoverSvids,
            3 => Self::DiscoverModes,
            4 => Self::EnterMode,
            5 => Self::ExitMode,
            6 => Self::Attention,
            16 => Self::DpStatusUpdate,
            17 => Self::DpConfigure,
            _ => return None,
        })
    }
}

/// Decoded VDM header (one 32-bit Data Object).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VdmHeader {
    pub svid: u16,
    pub vdm_type: VdmType,
    pub version: StructuredVdmVersion,
    pub object_position: u8,
    pub command_type: CommandType,
    pub command: u8,
}

impl VdmHeader {
    pub fn structured(svid: u16, command: VdmCommand, command_type: CommandType) -> Self {
        Self {
            svid,
            vdm_type: VdmType::Structured,
            version: StructuredVdmVersion::V2_0,
            object_position: 0,
            command_type,
            command: command as u8,
        }
    }

    pub fn encode(&self) -> u32 {
        ((self.svid as u32) << 16)
            | ((self.vdm_type as u32 & 0x1) << 15)
            | ((self.version as u32 & 0x3) << 13)
            | ((self.object_position as u32 & 0x7) << 8)
            | ((self.command_type as u32 & 0x3) << 6)
            | (self.command as u32 & 0x1F)
    }

    pub fn decode(raw: u32) -> Self {
        Self {
            svid: ((raw >> 16) & 0xFFFF) as u16,
            vdm_type: if (raw >> 15) & 0x1 != 0 {
                VdmType::Structured
            } else {
                VdmType::Unstructured
            },
            version: match (raw >> 13) & 0x3 {
                0b01 => StructuredVdmVersion::V2_0,
                _ => StructuredVdmVersion::V1_0,
            },
            object_position: ((raw >> 8) & 0x7) as u8,
            command_type: CommandType::from_bits(((raw >> 6) & 0x3) as u8),
            command: (raw & 0x1F) as u8,
        }
    }
}

// ── DisplayPort Alt Mode VDOs (VESA DP Alt 2.0) ───────────────────

/// DP Capabilities VDO (sent in Discover Modes ACK by a UFP/DFP_D).
///
/// Bit layout:
///   0..1   Port Capability (1=UFP_D, 2=DFP_D, 3=both)
///   2..5   Signaling Rate (bitmap: 1=HBR3, 2=DP2.0 UHBR10/13.5/20)
///   6      Receptacle (0=plug, 1=receptacle)
///   7      USB 2.0 Not Used
///   8..15  DFP_D Pin Assignment bitmap (A..F)
///   16..23 UFP_D Pin Assignment bitmap (A..F)
///   24..31 Reserved
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DpCapabilitiesVdo(pub u32);

impl DpCapabilitiesVdo {
    pub fn port_capability(self) -> u8 {
        (self.0 & 0x3) as u8
    }
    pub fn signaling(self) -> u8 {
        ((self.0 >> 2) & 0xF) as u8
    }
    pub fn receptacle(self) -> bool {
        (self.0 >> 6) & 0x1 != 0
    }
    pub fn dfp_d_pin_assignments(self) -> u8 {
        ((self.0 >> 8) & 0xFF) as u8
    }
    pub fn ufp_d_pin_assignments(self) -> u8 {
        ((self.0 >> 16) & 0xFF) as u8
    }
    /// `DP_CAP_PIN_ASSIGN_UFP_D`: the UFP_D pin set, swapping the two
    /// fields for a plug (receptacle bit clear).
    pub fn pin_assign_ufp_d(self) -> u8 {
        if self.receptacle() {
            self.ufp_d_pin_assignments()
        } else {
            self.dfp_d_pin_assignments()
        }
    }
    /// `DP_CAP_PIN_ASSIGN_DFP_D`: the DFP_D pin set, plug-aware.
    pub fn pin_assign_dfp_d(self) -> u8 {
        if self.receptacle() {
            self.dfp_d_pin_assignments()
        } else {
            self.ufp_d_pin_assignments()
        }
    }
    /// `DP_CAP_UHBR_13_5_SUPPORT` (bit 26).
    pub fn uhbr_13_5_support(self) -> bool {
        (self.0 >> 26) & 0x1 != 0
    }
    /// `DP_CAP_CABLE_TYPE` (bits 29..28).
    pub fn cable_type(self) -> u8 {
        ((self.0 >> 28) & 0x3) as u8
    }
    /// `DP_CAP_DPAM_VERSION` (bit 30): DPAM 2.x capabilities present.
    pub fn dpam_version(self) -> bool {
        (self.0 >> 30) & 0x1 != 0
    }
}

/// `DP_CAP_SIGNALLING_*` values of the capabilities signalling field
/// (bits 5..2), also used in the Configure VDO.
pub const DP_SIGNALLING_HBR3: u8 = 1;
pub const DP_SIGNALLING_UHBR10: u8 = 2;
pub const DP_SIGNALLING_UHBR20: u8 = 3;

/// DP_Status VDO — sent by the UFP after Enter Mode and again on
/// Attention to surface HPD changes.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DpStatusVdo {
    pub port_connected: u8,      // bits 0..1: 0=disabled, 1=DFP_D, 2=UFP_D, 3=both
    pub power_low: bool,         // bit 2 (Vbus low)
    pub enabled: bool,           // bit 3
    pub prefer_multi_func: bool, // bit 4 (DP_STATUS_PREFER_MULTI_FUNC)
    pub switch_to_usb: bool,     // bit 5 (DP_STATUS_SWITCH_TO_USB)
    pub exit_dp_mode: bool,      // bit 6
    pub hpd_state: bool,         // bit 7
    pub hpd_irq: bool,           // bit 8
}

impl DpStatusVdo {
    pub fn encode(&self) -> u32 {
        (self.port_connected as u32 & 0x3)
            | ((self.power_low as u32) << 2)
            | ((self.enabled as u32) << 3)
            | ((self.prefer_multi_func as u32) << 4)
            | ((self.switch_to_usb as u32) << 5)
            | ((self.exit_dp_mode as u32) << 6)
            | ((self.hpd_state as u32) << 7)
            | ((self.hpd_irq as u32) << 8)
    }

    pub fn decode(raw: u32) -> Self {
        Self {
            port_connected: (raw & 0x3) as u8,
            power_low: (raw >> 2) & 0x1 != 0,
            enabled: (raw >> 3) & 0x1 != 0,
            prefer_multi_func: (raw >> 4) & 0x1 != 0,
            switch_to_usb: (raw >> 5) & 0x1 != 0,
            exit_dp_mode: (raw >> 6) & 0x1 != 0,
            hpd_state: (raw >> 7) & 0x1 != 0,
            hpd_irq: (raw >> 8) & 0x1 != 0,
        }
    }
}

/// DP Pin assignment values (VESA DP Alt 2.0 §6.5).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DpPinAssignment {
    A = 0x01,
    B = 0x02,
    C = 0x04,
    D = 0x08,
    E = 0x10,
    F = 0x20,
}

/// DP Configure VDO — sent by the DFP after Status Update.
/// Linux `DP_CONF_*`: bits 0..1 currently, bits 2..5 signalling,
/// bits 8..15 the single pin-assignment field
/// (`DP_CONF_PIN_ASSIGNEMENT_MASK = GENMASK(15, 8)`); there is no
/// second pin field at bits 23..16.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DpConfigureVdo {
    /// 0=USB, 1=UFP_U as DFP_D, 2=UFP_U as UFP_D.
    pub dp_config: u8,
    /// Signalling value (same encoding as Capabilities VDO).
    pub signaling: u8,
    /// Pin assignment bitmap, one `DpPinAssignment` bit.
    pub pin_assignment: u8,
}

impl DpConfigureVdo {
    pub fn encode(&self) -> u32 {
        (self.dp_config as u32 & 0x3)
            | ((self.signaling as u32 & 0xF) << 2)
            | ((self.pin_assignment as u32 & 0xFF) << 8)
    }

    pub fn decode(raw: u32) -> Self {
        Self {
            dp_config: (raw & 0x3) as u8,
            signaling: ((raw >> 2) & 0xF) as u8,
            pin_assignment: ((raw >> 8) & 0xFF) as u8,
        }
    }

    /// Build a "UFP_U as DFP_D, pin assignment X, HBR3" VDO, the
    /// configuration for a partner reporting `DP_STATUS_CON_DFP_D`.
    pub fn dfp_source(pin: DpPinAssignment) -> Self {
        Self {
            dp_config: 1,
            signaling: DP_SIGNALLING_HBR3,
            pin_assignment: pin as u8,
        }
    }
}

/// `DP_PIN_ASSIGN_MULTI_FUNC_MASK` / `DP_PIN_ASSIGN_DP_ONLY_MASK`:
/// B/D/F carry 2 DP lanes + USB SS, A/C/E carry 4 DP lanes.
pub const DP_PIN_MULTI_FUNC_MASK: u8 =
    DpPinAssignment::B as u8 | DpPinAssignment::D as u8 | DpPinAssignment::F as u8;
pub const DP_PIN_DP_ONLY_MASK: u8 =
    DpPinAssignment::A as u8 | DpPinAssignment::C as u8 | DpPinAssignment::E as u8;

/// Pick the initial pin assignment from an advertised bitmap, as
/// Linux `dp_altmode_configure` does: multi-function pins only when
/// the partner prefers them (`DP_STATUS_PREFER_MULTI_FUNC`), else
/// DP-only pins with C preferred. Linux leaves the filtered bitmap
/// in the Configure VDO; this driver needs one pin for the GPU
/// bridge, so within the filtered set it takes C > E > A or
/// D > F > B. `None` when nothing usable is advertised — never
/// configure a pin the partner did not offer.
pub fn dp_select_pin(advertised: u8, prefer_multi_func: bool) -> Option<DpPinAssignment> {
    let (set, order): (u8, &[DpPinAssignment]) =
        if prefer_multi_func && advertised & DP_PIN_MULTI_FUNC_MASK != 0 {
            (
                advertised & DP_PIN_MULTI_FUNC_MASK,
                &[DpPinAssignment::D, DpPinAssignment::F, DpPinAssignment::B],
            )
        } else if advertised & DP_PIN_DP_ONLY_MASK != 0 {
            (
                advertised & DP_PIN_DP_ONLY_MASK,
                &[DpPinAssignment::C, DpPinAssignment::E, DpPinAssignment::A],
            )
        } else if advertised & DP_PIN_MULTI_FUNC_MASK != 0 {
            // No DP-only pin offered: a multi-function pin is the
            // only way to configure DP at all (a D-only partner
            // without the preference bit must not strand the mode).
            (
                advertised & DP_PIN_MULTI_FUNC_MASK,
                &[DpPinAssignment::D, DpPinAssignment::F, DpPinAssignment::B],
            )
        } else {
            return None;
        };
    order.iter().copied().find(|pin| set & (*pin as u8) != 0)
}

// ── Builders for whole VDM messages ───────────────────────────────

/// Build a Discover Identity REQ — VDM header with no extra VDOs.
/// Sent on SVID 0xFF00.
pub fn build_discover_identity_req() -> Vec<u32> {
    alloc::vec![
        VdmHeader::structured(SVID_PD, VdmCommand::DiscoverIdentity, CommandType::Req).encode()
    ]
}

/// Build a Discover SVIDs REQ.
pub fn build_discover_svids_req() -> Vec<u32> {
    alloc::vec![
        VdmHeader::structured(SVID_PD, VdmCommand::DiscoverSvids, CommandType::Req).encode()
    ]
}

/// Build a Discover Modes REQ for `svid`.
pub fn build_discover_modes_req(svid: u16) -> Vec<u32> {
    alloc::vec![VdmHeader::structured(svid, VdmCommand::DiscoverModes, CommandType::Req).encode()]
}

/// Build an Enter Mode REQ for `svid` at `mode_position` (1..=6).
pub fn build_enter_mode_req(svid: u16, mode_position: u8) -> Vec<u32> {
    let mut h = VdmHeader::structured(svid, VdmCommand::EnterMode, CommandType::Req);
    h.object_position = mode_position & 0x7;
    alloc::vec![h.encode()]
}

/// Build an Exit Mode REQ for `svid` at `mode_position` (1..=6).
pub fn build_exit_mode_req(svid: u16, mode_position: u8) -> Vec<u32> {
    let mut h = VdmHeader::structured(svid, VdmCommand::ExitMode, CommandType::Req);
    h.object_position = mode_position & 0x7;
    alloc::vec![h.encode()]
}

/// Build a DP Status Update REQ (`DP_CMD_STATUS_UPDATE` = 16).
/// Linux `dp_altmode_work` sends one VDO with value 1.
pub fn build_dp_status_update_req(mode_position: u8) -> Vec<u32> {
    let mut h = VdmHeader::structured(
        SVID_DISPLAYPORT,
        VdmCommand::DpStatusUpdate,
        CommandType::Req,
    );
    h.object_position = mode_position & 0x7;
    alloc::vec![h.encode(), 1]
}

/// Build a DP Configure REQ (`DP_CMD_CONFIGURE` = 17) — VDM header
/// on SVID 0xFF01 followed by the Configure VDO. This is not an
/// Attention VDM; Attention (6) is partner-initiated status.
pub fn build_dp_configure_req(mode_position: u8, cfg: DpConfigureVdo) -> Vec<u32> {
    let mut h = VdmHeader::structured(SVID_DISPLAYPORT, VdmCommand::DpConfigure, CommandType::Req);
    h.object_position = mode_position & 0x7;
    alloc::vec![h.encode(), cfg.encode()]
}

// ── Discovery state machine (Alt-Mode entry) ──────────────────────

/// Phase of Alt-Mode discovery on a port.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AltModeState {
    Idle,
    DiscoveringIdentity,
    DiscoveringSvids,
    DiscoveringModes,
    EnteringMode,
    /// Mode entered; Status Update sent, awaiting its ACK (or an
    /// Attention carrying a usable status).
    UpdatingStatus,
    ConfiguringDp,
    Active,
    /// Exit Mode sent, awaiting its ACK.
    ExitingMode,
    Failed,
}

/// Outcome of a single discovery step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AltStepOutcome {
    /// Caller should `transmit(frame)` and wait for reply.
    Transmit(Vec<u32>),
    /// State machine is idle — nothing to send; awaiting an event.
    Idle,
    /// Discovery completed with this DP configuration.
    Active(DpConfigureVdo),
    /// Partner Attention while entered/active: HPD / IRQ_HPD status.
    /// `irq_hpd_count` on the driver has already been updated.
    Attention(DpStatusVdo),
    /// Exit Mode completed; the mode is no longer entered.
    Exited,
    /// Discovery failed (NAK / unsupported / timeout).
    Failed,
}

/// DP Alt-Mode discovery driver, initiator (DFP_U host) side,
/// following Linux `displayport.c`: Discover Identity/SVIDs/Modes,
/// Enter Mode, Status Update, status-driven Configure, then
/// Attention for HPD changes and Exit Mode on request. The TCPM
/// passes received VDOs in via [`feed_response`]; the state machine
/// returns the next VDM frame to transmit.
///
/// Local (port) capabilities are not plumbed into this driver, so
/// pin/signalling selection uses the partner's advertised sets
/// alone, where Linux intersects port/partner/plug VDOs. That is a
/// remainder, not a licence to configure unadvertised values.
#[derive(Debug)]
pub struct DpAltModeDriver {
    pub state: AltModeState,
    /// Position of the DP mode in the partner's mode list (1..=6).
    /// Set when Discover Modes ACKs.
    pub dp_mode_position: u8,
    /// Caps reported by the partner — used to pick a pin assignment.
    pub last_caps: Option<DpCapabilitiesVdo>,
    /// Last Status VDO (Status Update ACK or Attention).
    pub last_status: Option<DpStatusVdo>,
    /// HPD level from the last status, once configured.
    pub hpd: bool,
    /// IRQ_HPD pulses counted while HPD was high, as Linux counts
    /// them for the `irq_hpd` sysfs attribute.
    pub irq_hpd_count: u32,
    /// Configuration sent in Configure, until its ACK lands.
    pub pending_cfg: Option<DpConfigureVdo>,
    /// Active configuration once we reach `Active`.
    pub active_cfg: Option<DpConfigureVdo>,
}

impl Default for DpAltModeDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl DpAltModeDriver {
    pub const fn new() -> Self {
        Self {
            state: AltModeState::Idle,
            dp_mode_position: 0,
            last_caps: None,
            last_status: None,
            hpd: false,
            irq_hpd_count: 0,
            pending_cfg: None,
            active_cfg: None,
        }
    }

    /// Kick off discovery from `Idle`.
    pub fn start(&mut self) -> AltStepOutcome {
        self.state = AltModeState::DiscoveringIdentity;
        AltStepOutcome::Transmit(build_discover_identity_req())
    }

    /// Leave the mode: transmit Exit Mode. Valid once entered
    /// (`UpdatingStatus` / `ConfiguringDp` / `Active`); elsewhere a
    /// no-op returning `Idle`.
    pub fn exit(&mut self) -> AltStepOutcome {
        if matches!(
            self.state,
            AltModeState::UpdatingStatus | AltModeState::ConfiguringDp | AltModeState::Active
        ) {
            self.state = AltModeState::ExitingMode;
            AltStepOutcome::Transmit(build_exit_mode_req(SVID_DISPLAYPORT, self.dp_mode_position))
        } else {
            AltStepOutcome::Idle
        }
    }

    fn fail(&mut self) -> AltStepOutcome {
        self.state = AltModeState::Failed;
        self.pending_cfg = None;
        AltStepOutcome::Failed
    }

    /// Record a status VDO and act on it, mirroring Linux
    /// `dp_altmode_status_update`. `configured` is whether a DP
    /// configuration is already in force.
    fn on_status(&mut self, status: DpStatusVdo) -> AltStepOutcome {
        self.last_status = Some(status);
        let configured = self.active_cfg.is_some();
        if status.exit_dp_mode || (configured && status.switch_to_usb) {
            // Linux exits on EXIT_DP_MODE and reconfigures to USB on
            // SWITCH_TO_USB, keeping the mode entered for sysfs
            // reconfiguration. This driver has no such surface, so
            // both leave the mode rather than strand it entered
            // with no DP configuration.
            return self.exit();
        }
        if !configured {
            if status.port_connected == 0 {
                // Nothing connected yet; wait for an Attention with
                // a connection instead of configuring USB.
                self.state = AltModeState::UpdatingStatus;
                return AltStepOutcome::Idle;
            }
            return match self.configure_for(status) {
                Some(cfg) => {
                    self.pending_cfg = Some(cfg);
                    self.state = AltModeState::ConfiguringDp;
                    AltStepOutcome::Transmit(build_dp_configure_req(self.dp_mode_position, cfg))
                }
                None => self.exit(),
            };
        }
        if status.hpd_state && status.hpd_irq {
            self.irq_hpd_count += 1;
        }
        self.hpd = status.hpd_state;
        AltStepOutcome::Attention(status)
    }

    /// The Configure VDO for a status connection, mirroring Linux
    /// `dp_altmode_configure` on the partner side: connection
    /// DFP_D configures UFP_U as DFP_D from the raw UFP_D pin
    /// field; UFP_D/both configures UFP_U as UFP_D from the
    /// receptacle-aware UFP_D pin set.
    fn configure_for(&self, status: DpStatusVdo) -> Option<DpConfigureVdo> {
        let caps = self.last_caps?;
        let (dp_config, advertised) = match status.port_connected {
            1 => (1, caps.ufp_d_pin_assignments()),
            2 | 3 => (2, caps.pin_assign_ufp_d()),
            _ => return None,
        };
        let pin = dp_select_pin(advertised, status.prefer_multi_func)?;
        let signaling = caps.signaling();
        if signaling == 0 {
            return None;
        }
        Some(DpConfigureVdo {
            dp_config,
            signaling,
            pin_assignment: pin as u8,
        })
    }

    /// Feed a partner response (header + VDOs) into the state machine.
    /// Returns the next action.
    pub fn feed_response(&mut self, vdos: &[u32]) -> AltStepOutcome {
        if vdos.is_empty() {
            return self.fail();
        }
        let h = VdmHeader::decode(vdos[0]);
        if h.vdm_type != VdmType::Structured {
            return self.fail();
        }
        let cmd = VdmCommand::from_u8(h.command);

        // Attention is partner-initiated (REQ), not a response to a
        // request of ours; it is only meaningful once entered.
        if cmd == Some(VdmCommand::Attention) {
            if h.svid != SVID_DISPLAYPORT || h.command_type != CommandType::Req {
                // Another mode's Attention, or a malformed one: not
                // ours to act on, and no reason to drop a live DP
                // session over it.
                return AltStepOutcome::Idle;
            }
            if !matches!(
                self.state,
                AltModeState::UpdatingStatus | AltModeState::ConfiguringDp | AltModeState::Active
            ) || vdos.len() < 2
            {
                return AltStepOutcome::Idle;
            }
            return self.on_status(DpStatusVdo::decode(vdos[1]));
        }

        if h.command_type != CommandType::Ack {
            // NAK/BUSY. Linux exits the mode on Status Update and
            // Configure NAKs; discovery NAKs abort discovery.
            return match (self.state, cmd) {
                (AltModeState::UpdatingStatus, Some(VdmCommand::DpStatusUpdate))
                | (AltModeState::ConfiguringDp, Some(VdmCommand::DpConfigure)) => {
                    self.pending_cfg = None;
                    self.exit()
                }
                (AltModeState::ExitingMode, Some(VdmCommand::ExitMode)) => {
                    // Still entered; report the refusal by staying
                    // Active (or failed if we never configured).
                    self.state = if self.active_cfg.is_some() {
                        AltModeState::Active
                    } else {
                        AltModeState::Failed
                    };
                    AltStepOutcome::Idle
                }
                _ => self.fail(),
            };
        }

        // ACKs must come from the SVID the request went to.
        let expected_svid = match cmd {
            Some(VdmCommand::DiscoverIdentity) | Some(VdmCommand::DiscoverSvids) => SVID_PD,
            _ => SVID_DISPLAYPORT,
        };
        if h.svid != expected_svid {
            return self.fail();
        }

        match (self.state, cmd) {
            (AltModeState::DiscoveringIdentity, Some(VdmCommand::DiscoverIdentity)) => {
                self.state = AltModeState::DiscoveringSvids;
                AltStepOutcome::Transmit(build_discover_svids_req())
            }
            (AltModeState::DiscoveringSvids, Some(VdmCommand::DiscoverSvids)) => {
                // Each VDO packs two 16-bit SVIDs (high then low);
                // 0x0000 terminates the list.
                let mut found_dp = false;
                'outer: for v in &vdos[1..] {
                    for svid in [(*v >> 16) as u16, (*v & 0xFFFF) as u16] {
                        if svid == 0 {
                            break 'outer;
                        }
                        if svid == SVID_DISPLAYPORT {
                            found_dp = true;
                            break 'outer;
                        }
                    }
                }
                if !found_dp {
                    return self.fail();
                }
                self.state = AltModeState::DiscoveringModes;
                AltStepOutcome::Transmit(build_discover_modes_req(SVID_DISPLAYPORT))
            }
            (AltModeState::DiscoveringModes, Some(VdmCommand::DiscoverModes)) => {
                if vdos.len() < 2 {
                    return self.fail();
                }
                let caps = DpCapabilitiesVdo(vdos[1]);
                // A valid capabilities VDO claims a capability and
                // advertises a pin assignment for it (Linux
                // dp_altmode_probe), plus a signalling value.
                let capability = caps.port_capability();
                let pins_ok = (capability & 1 == 0 || caps.pin_assign_ufp_d() != 0)
                    && (capability & 2 == 0 || caps.pin_assign_dfp_d() != 0);
                if capability == 0 || !pins_ok || caps.signaling() == 0 {
                    return self.fail();
                }
                self.last_caps = Some(caps);
                self.dp_mode_position = 1;
                self.state = AltModeState::EnteringMode;
                AltStepOutcome::Transmit(build_enter_mode_req(
                    SVID_DISPLAYPORT,
                    self.dp_mode_position,
                ))
            }
            (AltModeState::EnteringMode, Some(VdmCommand::EnterMode)) => {
                self.state = AltModeState::UpdatingStatus;
                AltStepOutcome::Transmit(build_dp_status_update_req(self.dp_mode_position))
            }
            (AltModeState::UpdatingStatus, Some(VdmCommand::DpStatusUpdate)) => {
                if vdos.len() < 2 {
                    return self.fail();
                }
                self.on_status(DpStatusVdo::decode(vdos[1]))
            }
            (AltModeState::ConfiguringDp, Some(VdmCommand::DpConfigure)) => {
                let Some(cfg) = self.pending_cfg.take() else {
                    return self.fail();
                };
                self.active_cfg = Some(cfg);
                if let Some(status) = self.last_status {
                    self.hpd = status.hpd_state;
                    if status.hpd_state && status.hpd_irq {
                        self.irq_hpd_count += 1;
                    }
                }
                self.state = AltModeState::Active;
                AltStepOutcome::Active(cfg)
            }
            (AltModeState::ExitingMode, Some(VdmCommand::ExitMode)) => {
                self.active_cfg = None;
                self.pending_cfg = None;
                self.hpd = false;
                self.state = AltModeState::Idle;
                AltStepOutcome::Exited
            }
            // A late or duplicate ACK while configured/exiting is
            // not a reason to drop the session.
            (AltModeState::Active, _) | (AltModeState::ExitingMode, _) => AltStepOutcome::Idle,
            _ => self.fail(),
        }
    }
}

// ── USB4 entry driver (EnterUSB, #1194) ────────────────────────────

/// Phase of USB4 entry on a port, initiator side. Unlike DP Alt Mode
/// there is no Enter Mode exchange: USB4 has no SVID, so entry is
/// Discover Identity (confirming the partner's USB4 capability) and
/// then the Enter_USB data message itself (USB PD 3.1 §6.4.9).
/// EnterUSB has no response VDM — GoodCRC is link-layer, handled by
/// the TCPC/PHY — so transmission is the completion signal: the
/// driver reports `TransmitEnterUsb` from `EnteringUsb`, and the
/// caller moves it to `Active` once the transmit succeeds.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Usb4EntryState {
    Idle,
    DiscoveringIdentity,
    EnteringUsb,
    Active,
    Failed,
}

/// Outcome of a single USB4 entry step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Usb4EntryOutcome {
    /// Caller should transmit these VDOs as a VendorDefined message
    /// and wait for the reply.
    TransmitVdm(Vec<u32>),
    /// Caller should transmit this EUDO as an EnterUsb data message.
    /// No reply is expected; call `mark_entered` once it is sent.
    TransmitEnterUsb(EnterUsbDataObject),
    /// Entry failed (NAK / partner not USB4-capable / malformed).
    Failed,
}

/// Bare-bones USB4 entry driver, initiator side. The TCPM passes
/// received VDOs in via [`feed_response`]; the state machine returns
/// the next frame to transmit. The responder half — answering
/// Discover Identity and recording an inbound Enter_USB — lives in
/// the port wrapper (`narf-drivers-usbpd::altmode_usb4`), which
/// owns the TCPC.
#[derive(Debug)]
pub struct Usb4EntryDriver {
    pub state: Usb4EntryState,
    /// Entry parameters transmitted in the Enter_USB message once
    /// the partner's USB4 capability is confirmed.
    pub entry_params: EnterUsbDataObject,
}

impl Usb4EntryDriver {
    pub fn new(entry_params: EnterUsbDataObject) -> Self {
        Self {
            state: Usb4EntryState::Idle,
            entry_params,
        }
    }

    /// Kick off entry from `Idle`.
    pub fn start(&mut self) -> Usb4EntryOutcome {
        self.state = Usb4EntryState::DiscoveringIdentity;
        Usb4EntryOutcome::TransmitVdm(build_discover_identity_req())
    }

    /// Feed a partner response (header + VDOs) into the state machine.
    /// Returns the next action.
    pub fn feed_response(&mut self, vdos: &[u32]) -> Usb4EntryOutcome {
        if vdos.is_empty() {
            self.state = Usb4EntryState::Failed;
            return Usb4EntryOutcome::Failed;
        }
        let h = VdmHeader::decode(vdos[0]);
        if h.command_type != CommandType::Ack {
            self.state = Usb4EntryState::Failed;
            return Usb4EntryOutcome::Failed;
        }
        match (self.state, VdmCommand::from_u8(h.command)) {
            (Usb4EntryState::DiscoveringIdentity, Some(VdmCommand::DiscoverIdentity)) => {
                // Discover Identity ACK for a UFP carries ID header,
                // cert stat, product, then UFP VDO1 at index 4; the
                // entry decision keys on its USB4 capability bit
                // alone (other fields are the partner's, not ours
                // to interpret here).
                if vdos.len() < 5 || !ufp_vdo1_usb4_capable(vdos[4]) {
                    self.state = Usb4EntryState::Failed;
                    return Usb4EntryOutcome::Failed;
                }
                self.state = Usb4EntryState::EnteringUsb;
                Usb4EntryOutcome::TransmitEnterUsb(self.entry_params)
            }
            _ => {
                self.state = Usb4EntryState::Failed;
                Usb4EntryOutcome::Failed
            }
        }
    }

    /// Record that the Enter_USB message was transmitted. Only
    /// valid from `EnteringUsb`; a no-op elsewhere.
    pub fn mark_entered(&mut self) {
        if self.state == Usb4EntryState::EnteringUsb {
            self.state = Usb4EntryState::Active;
        }
    }
}

/// USB4 capability bit of a UFP VDO1: device-capability nibble
/// (bits 27:24) bit 3. See the UFP VDO1 layout in Linux
/// `include/linux/usb/pd_vdo.h` (`VDO_UFP_DEVCAP`,
/// `VDO_UFP_DEVCAP_USB4`).
pub fn ufp_vdo1_usb4_capable(vdo1: u32) -> bool {
    (vdo1 >> 24) & 0xF & 0x8 != 0
}

/// Build a minimal Discover Identity ACK for a USB4-capable UFP:
/// VDM header + ID header + cert stat + product + UFP VDO1. Only
/// the fields the entry decision reads are populated — the ID
/// header claims device capability + modal operation with the
/// caller's vendor id, and UFP VDO1 carries only the USB4
/// capability bit; every other field is zero. The caller supplies
/// the vendor id (a fixture value in tests; the device's real VID
/// on hardware).
pub fn build_usb4_identity_ack(vid: u16) -> Vec<u32> {
    let id_header: u32 = (1 << 30) // device capable
        | (1 << 26) // modal operation supported
        | (vid as u32);
    let ufp_vdo1: u32 = 0x8 << 24; // device-capability USB4 bit
    alloc::vec![
        VdmHeader::structured(SVID_PD, VdmCommand::DiscoverIdentity, CommandType::Ack).encode(),
        id_header,
        0, // cert stat
        0, // product
        ufp_vdo1,
    ]
}
