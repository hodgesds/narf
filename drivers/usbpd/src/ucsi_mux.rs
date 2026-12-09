// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! UCSI connectors as Type-C switch / mux consumers.
//!
//! The PPM reports what is attached; the port's orientation switch and
//! mode mux (found through the connector's firmware node, `typec_mux`
//! class) are told, in the order Linux's UCSI driver tells them:
//!
//! - registration with a partner attached: orientation, then the USB role
//!   (`ucsi_register_port`);
//! - connect / disconnect: the partner change — mode by partner type, then
//!   the USB role — then the orientation (`ucsi_handle_connector_change`,
//!   `ucsi_partner_change`, `ucsi_orientation`); a disconnect then puts the
//!   mux in the safe state (`ucsi_unregister_partner`);
//! - a partner-type change while connected: the partner change.
//!
//! The USB role step itself is [`crate::usb_role::ucsi_connector_changed`];
//! [`ucsi_mux_before_role`] and [`ucsi_mux_after_role`] bracket it. All are
//! awaited by the UCSI task: a provider may sleep (the Intel PMC mux waits
//! for the PMC IPC).
//!
//! Alternate-mode mux states do not come from here. They come through the
//! Type-C bus, as in Linux:
//! - UCSI registers the partner's alternate modes
//!   ([`crate::ucsi_altmodes`]);
//! - the DisplayPort driver binds to them ([`crate::typec_displayport`]);
//! - UCSI's emulation answers its VDMs ([`crate::ucsi_displayport`]);
//! - its states reach the mux through `typec_altmode_notify`.
//!
//! A mode firmware entered itself is left alone: the partner mode is
//! already active, or the emulated Enter finds the CAM current.
//!
//! LINUX-GAP: there is no Thunderbolt alternate-mode driver or UCSI
//! `thunderbolt.c` emulation, so no TBT mux state is sent.

use narf_drivers_extcon::typec::{Orientation, TypecConnector};
use narf_drivers_extcon::typec_mux::{
    TYPEC_MODE_AUDIO, TYPEC_MODE_DEBUG, TYPEC_STATE_SAFE, TYPEC_STATE_USB,
};

use crate::ucsi::Connector;

/// `UCSI_CONSTAT_PARTNER_TYPE_DEBUG` / `_AUDIO`.
pub const PARTNER_TYPE_DEBUG: u8 = 5;
pub const PARTNER_TYPE_AUDIO: u8 = 6;

/// How a published state differs from the last one, in UCSI's terms.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum UcsiEvent {
    /// The PPM is unavailable (a transport failure, not a detach), or
    /// nothing a mux consumer acts on changed.
    None,
    /// The first available state of the connector (`ucsi_register_port`).
    Register,
    /// `UCSI_CONSTAT_CONNECT_CHANGE`.
    Connect,
    /// `UCSI_CONSTAT_PARTNER_CHANGE` with a partner attached.
    Partner,
}

pub(crate) fn ucsi_event(previous: Option<&Connector>, connector: &Connector) -> UcsiEvent {
    if !connector.available {
        return UcsiEvent::None;
    }
    match previous.filter(|p| p.available) {
        None => UcsiEvent::Register,
        Some(p) if p.connected != connector.connected => UcsiEvent::Connect,
        Some(p) if connector.connected && p.partner_type != connector.partner_type => {
            UcsiEvent::Partner
        }
        Some(_) => UcsiEvent::None,
    }
}

/// `ucsi_orientation`. UCSI before 2.0 reports no orientation and Linux
/// leaves the switch alone; NARF sees that as a connected status without
/// one, and as a disconnect after such a status.
async fn ucsi_orientation(
    typec: &TypecConnector,
    previous: Option<&Connector>,
    connector: &Connector,
) {
    let orientation = if connector.connected {
        match connector.reversed {
            Some(false) => Orientation::Normal,
            Some(true) => Orientation::Reversed,
            None => return,
        }
    } else {
        if previous.is_some_and(|p| p.reversed.is_none()) {
            return;
        }
        Orientation::Unknown
    };
    // Linux ignores the answer; a deferred switch gets it on registration.
    let _ = typec.typec_set_orientation(orientation).await;
}

/// The mode part of `ucsi_partner_change` for a connected partner.
async fn ucsi_partner_mode(typec: &TypecConnector, connector: &Connector) {
    let mode = match connector.partner_type {
        PARTNER_TYPE_DEBUG => TYPEC_MODE_DEBUG,
        PARTNER_TYPE_AUDIO => TYPEC_MODE_AUDIO,
        _ if connector.usb => TYPEC_STATE_USB,
        _ => return,
    };
    let _ = typec.typec_set_mode(mode).await;
}

/// The switch / mux steps that precede the USB role.
pub(crate) async fn ucsi_mux_before_role(
    typec: &TypecConnector,
    previous: Option<&Connector>,
    connector: &Connector,
) {
    match ucsi_event(previous, connector) {
        UcsiEvent::Register if connector.connected => {
            ucsi_orientation(typec, None, connector).await;
        }
        UcsiEvent::Connect | UcsiEvent::Partner if connector.connected => {
            ucsi_partner_mode(typec, connector).await;
        }
        _ => {}
    }
}

/// The switch / mux steps that follow the USB role.
pub(crate) async fn ucsi_mux_after_role(
    typec: &TypecConnector,
    previous: Option<&Connector>,
    connector: &Connector,
) {
    if ucsi_event(previous, connector) != UcsiEvent::Connect {
        return;
    }
    ucsi_orientation(typec, previous, connector).await;
    if !connector.connected {
        // ucsi_unregister_partner: the partner registered at connect.
        let _ = typec.typec_set_mode(TYPEC_STATE_SAFE).await;
    }
}
