// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EAPOL control-port routing per family (Refs #2986).
//!
//! EAPOL frames split two ways: EAP-Packet (authentication,
//! including EAP-WSC for WPS) and EAPOL-Key (the 4-way
//! handshake). On the in-driver families the passthrough is
//! Key-only, so EAP-WSC enrolment can never start; on the
//! external-supplicant family everything goes up. The routing
//! decision also depends on association state: before
//! association only EAP-Packet identity/start frames make
//! sense, and after the port opens, EAP-Packet is mostly
//! noise except during WPS or re-authentication.
//!
//! This module is that routing decision, pure: frame type +
//! association/port state + family shape in, destination out.
//! Per-family wiring slices match on the destination instead
//! of open-coding the matrix.

/// EAPOL packet type (802.1X).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EapolType {
    /// EAP-Packet (type 0): authentication / WPS.
    EapPacket,
    /// EAPOL-Start (type 1).
    Start,
    /// EAPOL-Logoff (type 2).
    Logoff,
    /// EAPOL-Key (type 3): 4-way handshake.
    Key,
    /// EAPOL-Encapsulated-ASF-Alert (type 4): never used here.
    AsfAlert,
}

impl EapolType {
    /// Decode the wire type byte.
    pub const fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::EapPacket),
            1 => Some(Self::Start),
            2 => Some(Self::Logoff),
            3 => Some(Self::Key),
            4 => Some(Self::AsfAlert),
            _ => None,
        }
    }
}

/// Where a frame goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapolDestination {
    /// In-driver supplicant / WPS enrollee.
    InDriverSupplicant,
    /// External supplicant via the control port (userspace).
    ExternalSupplicant,
    /// In-driver 4-way handshake handler.
    KeyHandler,
    /// Drop and count: frame makes no sense in this state.
    Drop,
}

/// Family shape: where the supplicant lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupplicantShape {
    /// Supplicant in-driver (ath/rtw/mt76 style).
    InDriver,
    /// Supplicant external (iwlwifi style): EAPOL goes up.
    External,
}

/// Association / port state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortState {
    /// Associated to a BSS.
    pub associated: bool,
    /// Controlled port open (keys installed).
    pub port_open: bool,
    /// WPS enrolment in progress.
    pub wps_active: bool,
    /// Re-authentication in progress.
    pub reauth_active: bool,
}

/// Route one EAPOL frame.
///
/// Matrix:
/// - Key frames always go to the key handler when associated;
///   unassociated Key frames drop (no handshake can be live).
/// - EAP-Packet goes to the supplicant (in-driver or external
///   by family) when unassociated (identity), during WPS, or
///   during re-auth; with the port open and none of those, it
///   drops as noise.
/// - Start/Logoff are supplicant signalling pre-association;
///   after association they drop.
/// - ASF-Alert always drops.
pub fn route_eapol(
    frame_type: EapolType,
    shape: SupplicantShape,
    state: PortState,
) -> EapolDestination {
    let supplicant = match shape {
        SupplicantShape::InDriver => EapolDestination::InDriverSupplicant,
        SupplicantShape::External => EapolDestination::ExternalSupplicant,
    };
    match frame_type {
        EapolType::Key => {
            if state.associated {
                EapolDestination::KeyHandler
            } else {
                EapolDestination::Drop
            }
        }
        EapolType::EapPacket => {
            if !state.associated || state.wps_active || state.reauth_active {
                supplicant
            } else {
                EapolDestination::Drop
            }
        }
        EapolType::Start | EapolType::Logoff => {
            if state.associated {
                EapolDestination::Drop
            } else {
                supplicant
            }
        }
        EapolType::AsfAlert => EapolDestination::Drop,
    }
}

/// Whether the controlled port should admit data frames:
/// only when associated and keys are installed, except
/// EAPOL itself which the routing above handles.
pub const fn data_admitted(state: PortState) -> bool {
    state.associated && state.port_open
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> PortState {
        PortState {
            associated: false,
            port_open: false,
            wps_active: false,
            reauth_active: false,
        }
    }

    #[test]
    fn wire_decode() {
        assert_eq!(EapolType::from_wire(0), Some(EapolType::EapPacket));
        assert_eq!(EapolType::from_wire(3), Some(EapolType::Key));
        assert_eq!(EapolType::from_wire(9), None);
    }

    #[test]
    fn eap_packet_reaches_supplicant_pre_association() {
        assert_eq!(
            route_eapol(EapolType::EapPacket, SupplicantShape::InDriver, state()),
            EapolDestination::InDriverSupplicant
        );
        assert_eq!(
            route_eapol(EapolType::EapPacket, SupplicantShape::External, state()),
            EapolDestination::ExternalSupplicant
        );
    }

    #[test]
    fn wps_and_reauth_keep_eap_packet_flowing() {
        let mut s = state();
        s.associated = true;
        s.port_open = true;
        assert_eq!(
            route_eapol(EapolType::EapPacket, SupplicantShape::InDriver, s),
            EapolDestination::Drop
        );
        s.wps_active = true;
        assert_eq!(
            route_eapol(EapolType::EapPacket, SupplicantShape::InDriver, s),
            EapolDestination::InDriverSupplicant
        );
        s.wps_active = false;
        s.reauth_active = true;
        assert_eq!(
            route_eapol(EapolType::EapPacket, SupplicantShape::InDriver, s),
            EapolDestination::InDriverSupplicant
        );
    }

    #[test]
    fn key_frames_need_association() {
        assert_eq!(
            route_eapol(EapolType::Key, SupplicantShape::InDriver, state()),
            EapolDestination::Drop
        );
        let mut s = state();
        s.associated = true;
        assert_eq!(
            route_eapol(EapolType::Key, SupplicantShape::External, s),
            EapolDestination::KeyHandler
        );
    }

    #[test]
    fn start_logoff_and_asf() {
        assert_eq!(
            route_eapol(EapolType::Start, SupplicantShape::InDriver, state()),
            EapolDestination::InDriverSupplicant
        );
        let mut s = state();
        s.associated = true;
        assert_eq!(
            route_eapol(EapolType::Logoff, SupplicantShape::InDriver, s),
            EapolDestination::Drop
        );
        assert_eq!(
            route_eapol(EapolType::AsfAlert, SupplicantShape::InDriver, state()),
            EapolDestination::Drop
        );
    }

    #[test]
    fn data_admission_needs_association_and_keys() {
        assert!(!data_admitted(state()));
        let mut s = state();
        s.associated = true;
        assert!(!data_admitted(s));
        s.port_open = true;
        assert!(data_admitted(s));
    }
}
