// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Type-C class devices the port drivers register: each port's
//! capability, and the partner, cable and plug devices that UCSI and the
//! TCPM add and remove as connections come and go.
//!
//! Linux ref: `drivers/usb/typec/ucsi/ucsi.c` (`ucsi_register_port`,
//! `ucsi_register_partner`, `ucsi_unregister_partner`,
//! `ucsi_register_cable`, `ucsi_register_plug`, `ucsi_check_cable`,
//! `ucsi_check_altmodes`, `ucsi_check_connector_capability`,
//! `ucsi_pwr_opmode_change`) and `drivers/usb/typec/tcpm/tcpm.c`
//! (`tcpm_register_port`'s `typec_caps`, `tcpm_typec_connect`,
//! `tcpm_typec_disconnect`, `svdm_consume_identity_sop_prime`,
//! `tcpm_set_vconn`, `tcpm_get_pwr_opmode`).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_drivers_extcon::typec::devices::{
    typec_partner_set_num_altmodes, typec_partner_set_pd_revision, typec_plug_set_num_altmodes,
    typec_register_cable, typec_register_partner, typec_register_plug, typec_unregister_cable,
    typec_unregister_partner, USB_CAPABILITY_USB2, USB_CAPABILITY_USB3, USB_CAPABILITY_USB4,
};
use narf_drivers_extcon::typec::{
    Accessory, PdIdentity, PlugType, PortType, PwrOpMode, TypecCableDesc, TypecCapability,
    TypecConnector, TypecPartnerDesc, TypecRole,
};
use narf_usbpd::tcpc::{CcState, CcStatus, CurrentLimit};

use crate::cable_discovery::{CableIdentity, CableKind};
use crate::tcpm::{PortState, TcpmPort};
use crate::ucsi::Connector;

// ── UCSI ──────────────────────────────────────────────────────────────

/// `UCSI_CAP_ALT_MODE_DETAILS`, `UCSI_CAP_CABLE_DETAILS`.
pub const UCSI_CAP_ALT_MODE_DETAILS: u16 = 1 << 2;
pub const UCSI_CAP_CABLE_DETAILS: u16 = 1 << 5;

/// `UCSI_CONCAP_*` bits of GET_CONNECTOR_CAPABILITY.
const CONCAP_OPMODE_AUDIO_ACCESSORY: u32 = 1 << 3;
const CONCAP_OPMODE_DEBUG_ACCESSORY: u32 = 1 << 4;
const CONCAP_OPMODE_USB2: u32 = 1 << 5;
const CONCAP_OPMODE_USB3: u32 = 1 << 6;
const CONCAP_PROVIDER: u32 = 1 << 8;
const CONCAP_CONSUMER: u32 = 1 << 9;
/// `UCSI_CONCAP_EXT_OPMODE_USB4_GEN2/3/4_V2_0`.
const CONCAP_USB4: u32 = (1 << 14) | (1 << 17) | (1 << 18);

/// `UCSI_CONSTAT_PWR_OPMODE_*`.
pub const UCSI_PWR_OPMODE_PD: u8 = 3;
const UCSI_PWR_OPMODE_TYPEC1_5: u8 = 4;
const UCSI_PWR_OPMODE_TYPEC3_0: u8 = 5;

/// `UCSI_CONSTAT_PARTNER_TYPE_DEBUG` / `_AUDIO`.
const PARTNER_TYPE_DEBUG: u8 = 5;
const PARTNER_TYPE_AUDIO: u8 = 6;

/// `UCSI_VERSION_2_0`, `UCSI_VERSION_2_1`.
const UCSI_VERSION_2_0: u16 = 0x0200;
const UCSI_VERSION_2_1: u16 = 0x0210;

/// `UCSI_SPEC_REVISION_TO_BCD`: a 2-bit PD major revision field as BCD.
pub fn ucsi_spec_revision_to_bcd(field: u32) -> u16 {
    (((field & 3) + 1) as u16) << 8
}

/// The `typec_capability` `ucsi_register_port` fills in from
/// GET_CAPABILITY and GET_CONNECTOR_CAPABILITY.
pub fn ucsi_port_capability(c: &Connector) -> TypecCapability {
    let cap = c.capability;
    let port_type = match (cap & CONCAP_PROVIDER != 0, cap & CONCAP_CONSUMER != 0) {
        (true, true) => PortType::Drp,
        (false, true) => PortType::Snk,
        // A provider, or a connector reporting neither: the zero value,
        // TYPEC_PORT_SRC.
        _ => PortType::Src,
    };
    let mut accessory = Vec::new();
    if cap & CONCAP_OPMODE_AUDIO_ACCESSORY != 0 {
        accessory.push(Accessory::Audio);
    }
    if cap & CONCAP_OPMODE_DEBUG_ACCESSORY != 0 {
        accessory.push(Accessory::Debug);
    }
    let mut usb_capability = 0;
    if cap & CONCAP_OPMODE_USB2 != 0 {
        usb_capability |= USB_CAPABILITY_USB2;
    }
    if cap & CONCAP_OPMODE_USB3 != 0 {
        usb_capability |= USB_CAPABILITY_USB3;
    }
    if c.ppm_version >= UCSI_VERSION_2_0 && cap & CONCAP_USB4 != 0 {
        usb_capability |= USB_CAPABILITY_USB4;
    }
    TypecCapability {
        port_type,
        data: crate::usb_role::ucsi_port_data_caps(cap),
        revision: c.typec_version,
        pd_revision: c.pd_version,
        accessory,
        orientation_aware: c.ppm_version >= UCSI_VERSION_2_0,
        usb_capability,
    }
}

/// `ucsi_pwr_opmode_change`'s mapping of the connector's power operation
/// mode.
pub fn ucsi_pwr_opmode(power_mode: u8) -> PwrOpMode {
    match power_mode {
        UCSI_PWR_OPMODE_PD => PwrOpMode::Pd,
        UCSI_PWR_OPMODE_TYPEC1_5 => PwrOpMode::Current1A5,
        UCSI_PWR_OPMODE_TYPEC3_0 => PwrOpMode::Current3A0,
        _ => PwrOpMode::Usb,
    }
}

/// `ucsi_register_partner`'s description: accessory from the partner type,
/// PD from the power operation mode, and (UCSI 2.1) the partner's PD
/// revision from the connector capability.
pub fn ucsi_partner_desc(c: &Connector) -> TypecPartnerDesc {
    TypecPartnerDesc {
        usb_pd: c.power_mode == UCSI_PWR_OPMODE_PD,
        accessory: match c.partner_type {
            PARTNER_TYPE_DEBUG => Accessory::Debug,
            PARTNER_TYPE_AUDIO => Accessory::Audio,
            _ => Accessory::None,
        },
        pd_revision: ucsi_partner_pd_revision(c),
    }
}

/// `UCSI_CONCAP_PARTNER_PD_REVISION_V2_1` as BCD; 0 before UCSI 2.1.
fn ucsi_partner_pd_revision(c: &Connector) -> u16 {
    if c.ppm_version >= UCSI_VERSION_2_1 {
        ucsi_spec_revision_to_bcd(c.capability >> 27)
    } else {
        0
    }
}

/// `ucsi_register_cable`'s description from GET_CABLE_PROPERTY's flags.
///
/// LINUX-GAP: no `identity/` for UCSI cables (or partners): the identity
/// comes from GET_PD_MESSAGE, which NARF's UCSI driver does not issue.
pub fn ucsi_cable_desc(c: &Connector, flags: u8) -> TypecCableDesc {
    TypecCableDesc {
        // UCSI_CABLE_PROP_FLAG_PLUG_TYPE.
        plug_type: match (flags >> 3) & 3 {
            0 => PlugType::TypeA,
            1 => PlugType::TypeB,
            2 => PlugType::TypeC,
            _ => PlugType::None,
        },
        active: flags & (1 << 1) != 0,
        pd_revision: if c.ppm_version >= UCSI_VERSION_2_1 {
            ucsi_spec_revision_to_bcd(u32::from(flags) >> 6)
        } else {
            0
        },
        identity: None,
    }
}

/// Bring a UCSI port's class devices in line with the connector state the
/// PPM reported: register the partner on connect (then its cable and
/// SOP' plug once GET_CABLE_PROPERTY answered, and the alternate modes
/// and their counts once known), unregister cable and partner on
/// disconnect, and follow the power operation mode. An unavailable PPM
/// changes nothing. The connector's own PD object and alternate modes
/// register with the first available state ([`crate::ucsi_pd`],
/// [`crate::ucsi_altmodes`]); the partner's PD object follows its PD
/// contract and goes first at disconnect.
pub fn ucsi_sync_class(typec: &Arc<TypecConnector>, c: &Connector) {
    if !c.available {
        return;
    }
    crate::ucsi_pd::ucsi_register_device_pdos(typec, c);
    crate::ucsi_altmodes::ucsi_register_port_altmodes(typec, c);
    if !c.connected {
        crate::ucsi_pd::ucsi_unregister_partner_pdos(typec);
        crate::ucsi_altmodes::ucsi_unregister_partner_altmodes(typec);
        let _ = typec_unregister_cable(typec);
        let _ = typec_unregister_partner(typec);
        typec.typec_set_pwr_opmode(ucsi_pwr_opmode(c.power_mode));
        return;
    }
    if !typec.has_partner() {
        if let Err(e) = typec_register_partner(typec, ucsi_partner_desc(c)) {
            log(typec, "partner", e);
        }
    } else if c.ppm_version >= UCSI_VERSION_2_1 {
        // ucsi_check_connector_capability.
        typec_partner_set_pd_revision(typec, ucsi_partner_pd_revision(c));
    }
    typec.typec_set_pwr_opmode(ucsi_pwr_opmode(c.power_mode));
    let checked = crate::ucsi_altmodes::ucsi_register_partner_altmodes(typec, c);
    if let Some(n) = c.partner_altmodes {
        if typec.partner_num_altmodes() != Some(i32::from(n)) {
            let _ = typec_partner_set_num_altmodes(typec, i32::from(n));
        }
    }
    if checked {
        crate::ucsi_altmodes::ucsi_altmode_update_active(typec, c);
    }
    if c.power_mode == UCSI_PWR_OPMODE_PD {
        crate::ucsi_pd::ucsi_register_partner_pdos(typec, c);
    }
    if let Some(flags) = c.cable_flags {
        if !typec.has_cable() {
            if let Err(e) = typec_register_cable(typec, ucsi_cable_desc(c, flags)) {
                log(typec, "cable", e);
                return;
            }
            if c.ppm_features & UCSI_CAP_ALT_MODE_DETAILS != 0 {
                if let Err(e) = typec_register_plug(typec, 0) {
                    log(typec, "plug", e);
                }
            }
        }
        crate::ucsi_altmodes::ucsi_register_plug_altmodes(typec, c);
        if let Some(n) = c.plug_altmodes {
            let current = typec.plugs().iter().find(|p| p.0 == 0).map(|p| p.1);
            if current.is_some() && current != Some(i32::from(n)) {
                let _ = typec_plug_set_num_altmodes(typec, 0, i32::from(n));
            }
        }
    }
}

/// Report a failed registration. ENODEV is a port that is not (or no
/// longer) registered — a connector outside the class — and stays quiet.
fn log(typec: &TypecConnector, what: &str, errno: i64) {
    if errno == narf_lib::errno::ENODEV {
        return;
    }
    let _ = writeln!(
        narf_console::Writer,
        "typec: {}: failed to register {what} (errno {errno})",
        typec.port_name().unwrap_or_default(),
    );
}

// ── TCPM ──────────────────────────────────────────────────────────────

/// `tcpm_register_port`'s `typec_caps` for a NARF TCPC port: dual role in
/// power and data, Type-C 1.2, USB PD 3.0, orientation aware; no accessory
/// modes and no USB capability are described (no firmware node declares
/// them).
pub fn tcpm_port_capability() -> TypecCapability {
    TypecCapability {
        port_type: PortType::Drp,
        data: narf_drivers_extcon::typec::PortDataCaps::Drd,
        revision: 0x0120,
        pd_revision: 0x0300,
        accessory: Vec::new(),
        orientation_aware: true,
        usb_capability: 0,
    }
}

fn cc_is_rp(cc: CcState) -> bool {
    matches!(cc, CcState::RpDefault | CcState::Rp1A5 | CcState::Rp3A0)
}

/// `tcpm_port_is_debug` / `tcpm_port_is_audio` from the CC pair.
pub fn tcpm_cc_accessory(cc: CcStatus) -> Accessory {
    let both_rd = cc.cc1 == CcState::Rd && cc.cc2 == CcState::Rd;
    let both_rp = cc_is_rp(cc.cc1) && cc_is_rp(cc.cc2);
    if both_rd || both_rp {
        Accessory::Debug
    } else if cc.cc1 == CcState::Ra && cc.cc2 == CcState::Ra {
        Accessory::Audio
    } else {
        Accessory::None
    }
}

/// `tcpm_get_pwr_opmode` for a source before a contract: the Rp
/// this port presents (derived from PDO #1, driven onto the TCPC
/// at source startup).
pub fn tcpm_source_rp_opmode(limit: CurrentLimit) -> PwrOpMode {
    match limit {
        CurrentLimit::A3_0 => PwrOpMode::Current3A0,
        CurrentLimit::A1_5 => PwrOpMode::Current1A5,
        CurrentLimit::Default => PwrOpMode::Usb,
    }
}

/// `tcpm_get_pwr_opmode` of the partner's Rp, for a sink before a contract.
pub fn tcpm_rp_opmode(cc: CcStatus) -> PwrOpMode {
    let rp = if cc_is_rp(cc.cc1) { cc.cc1 } else { cc.cc2 };
    match rp {
        CcState::Rp3A0 => PwrOpMode::Current3A0,
        CcState::Rp1A5 => PwrOpMode::Current1A5,
        _ => PwrOpMode::Usb,
    }
}

/// Bring a TCPC port's class devices in line with the TCPM: a partner from
/// attach to detach (marked PD once a contract is live), the power
/// operation mode while attached and the VCONN role; detach also drops the
/// cable.
///
/// Linux registers the partner at SNK_READY / SRC_READY, which a partner
/// without PD reaches after the capability wait; NARF's TCPM has no such
/// state, so the partner is registered at attach.
/// As a source before a contract the mode is the Rp this port
/// presents (`tcpm_source_rp_opmode`).
pub fn tcpm_sync_class(conn: &Arc<TypecConnector>, port: &TcpmPort) {
    match port.state() {
        PortState::Unattached | PortState::ErrorRecovery => {
            // tcpm_reset_port: tcpm_typec_disconnect, then VCONN off
            // (tcpm_init_vconn). The power operation mode is left as it
            // was: Linux sets it only at SRC_STARTUP, SNK_STARTUP and the
            // READY states.
            let _ = typec_unregister_cable(conn);
            let _ = typec_unregister_partner(conn);
            conn.typec_set_vconn_role(TypecRole::Sink);
        }
        state @ (PortState::AttachedSnk | PortState::AttachedSrc) => {
            let sink = state == PortState::AttachedSnk;
            let live = port.contract_live();
            // The CC pair is read only when it decides something: the
            // partner's accessory, or a sink's Rp before a contract.
            let cc = if !conn.has_partner() || (sink && !live) {
                port.tcpc().cc_status().ok()
            } else {
                None
            };
            if !conn.has_partner() {
                let desc = TypecPartnerDesc {
                    usb_pd: live,
                    accessory: cc.map(tcpm_cc_accessory).unwrap_or(Accessory::None),
                    pd_revision: 0,
                };
                if let Err(e) = typec_register_partner(conn, desc) {
                    log(conn, "partner", e);
                }
            }
            let opmode = if live {
                PwrOpMode::Pd
            } else if sink {
                cc.map(tcpm_rp_opmode).unwrap_or(PwrOpMode::Usb)
            } else {
                tcpm_source_rp_opmode(port.source().rp_current_limit())
            };
            conn.typec_set_pwr_opmode(opmode);
            let supplying = if sink {
                port.sink().is_vconn_supplier()
            } else {
                port.source().is_vconn_supplier()
            };
            conn.typec_set_vconn_role(if supplying {
                TypecRole::Source
            } else {
                TypecRole::Sink
            });
        }
        PortState::Bist => {}
    }
}

/// `svdm_consume_identity_sop_prime`'s cable description from the near
/// plug's Discover Identity: plug type from the cable VDO, active from the
/// ID Header's product type, the plug's PD revision, and the identity.
pub fn tcpm_cable_desc(identity: &CableIdentity) -> TypecCableDesc {
    let near = &identity.near;
    let vdo1 = near.vdos[3];
    // VDO_TYPEC_CABLE_TYPE + USB_PLUG_TYPE_A.
    let plug_type = match (vdo1 >> 18) & 3 {
        0 => PlugType::TypeA,
        1 => PlugType::TypeB,
        2 => PlugType::TypeC,
        _ => PlugType::Captive,
    };
    let active = near.kind == CableKind::Active;
    TypecCableDesc {
        plug_type,
        active,
        pd_revision: near.pd_revision,
        identity: Some(PdIdentity {
            id_header: near.vdos[0],
            cert_stat: near.vdos[1],
            product: near.vdos[2],
            // The second cable VDO only for an active PD 3.0 cable.
            vdo: [
                vdo1,
                if active && near.pd_revision == 0x0300 {
                    near.vdos[4]
                } else {
                    0
                },
                0,
            ],
        }),
    }
}

/// Register the cable and its SOP' plug once discovery identified the near
/// plug, as `svdm_consume_identity_sop_prime` does; a cable already there
/// is kept.
///
/// LINUX-GAP: the plug's `number_of_alternate_modes` stays hidden: SOP'
/// Discover SVIDs / Modes are not run.
pub fn tcpm_register_cable(conn: &Arc<TypecConnector>, identity: &CableIdentity) {
    if conn.has_cable() {
        return;
    }
    if let Err(e) = typec_register_cable(conn, tcpm_cable_desc(identity)) {
        log(conn, "cable", e);
        return;
    }
    if let Err(e) = typec_register_plug(conn, 0) {
        log(conn, "plug", e);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "typec_devices_tests.rs"]
mod tests;
