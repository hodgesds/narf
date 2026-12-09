// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Type-C port drivers as USB role switch consumers.
//!
//! The port driver knows which data role the connector has — from the
//! partner type a UCSI PPM reports, or from the TCPM attach side and data
//! role swaps — and drives the USB role switch behind the connector to
//! match, finding it through the connector's firmware node.
//!
//! Linux ref: `drivers/usb/typec/ucsi/ucsi.c` (`ucsi_find_fwnode`,
//! `ucsi_register_port`, `ucsi_partner_change`) and
//! `drivers/usb/typec/tcpm/tcpm.c` (`tcpm_set_roles`, `tcpm_mux_set`,
//! `tcpm_dr_set`).

extern crate alloc;

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_drivers_extcon::fwnode::{fwnode_children, fwnode_property_read_u32, Fwnode};
use narf_drivers_extcon::typec::{
    DrSetFn, DrSetFuture, PortDataCaps, TypecConnector, TypecDataRole,
};
use narf_drivers_extcon::usb_role::{usb_role_string, UsbRole};
use narf_lib::errno::{EAGAIN, EPROBE_DEFER};

use crate::tcpm::{PortState, TcpmPort};
use crate::ucsi::Connector;

/// `UCSI_CONSTAT_PARTNER_TYPE_*`.
pub const PARTNER_TYPE_DFP: u8 = 1;
pub const PARTNER_TYPE_UFP: u8 = 2;
pub const PARTNER_TYPE_CABLE: u8 = 3;
pub const PARTNER_TYPE_CABLE_AND_UFP: u8 = 4;

/// `UCSI_CONCAP_OPMODE_DFP` / `_UFP` / `_DRP`.
const CONCAP_OPMODE_DFP: u32 = 1 << 0;
const CONCAP_OPMODE_UFP: u32 = 1 << 1;
const CONCAP_OPMODE_DRP: u32 = 1 << 2;

/// `ucsi_find_fwnode`: the `num`th child of the PPM's firmware node
/// (1-based), or the child whose `reg` is `num - 1`.
pub fn ucsi_find_fwnode(ppm: &Fwnode, num: u8) -> Option<Fwnode> {
    let mut i: u32 = 1;
    for child in fwnode_children(ppm) {
        match fwnode_property_read_u32(&child, "reg") {
            None if i == u32::from(num) => return Some(child),
            Some(port) if port == u32::from(num).wrapping_sub(1) => return Some(child),
            _ => {}
        }
        i += 1;
    }
    None
}

/// `typec_capability.data` from GET_CONNECTOR_CAPABILITY's operation mode
/// (`ucsi_register_port`); a connector reporting none stays at the zero
/// value, `TYPEC_PORT_DFP`.
pub fn ucsi_port_data_caps(capability: u32) -> PortDataCaps {
    if capability & CONCAP_OPMODE_DRP != 0 {
        PortDataCaps::Drd
    } else if capability & CONCAP_OPMODE_DFP != 0 {
        PortDataCaps::Dfp
    } else if capability & CONCAP_OPMODE_UFP != 0 {
        PortDataCaps::Ufp
    } else {
        PortDataCaps::Dfp
    }
}

/// The partner-type switch shared by `ucsi_register_port` and
/// `ucsi_partner_change`: the USB role and the class data role, if any.
pub fn ucsi_partner_roles(partner_type: u8) -> (UsbRole, Option<TypecDataRole>) {
    match partner_type {
        PARTNER_TYPE_UFP | PARTNER_TYPE_CABLE_AND_UFP => (UsbRole::Host, Some(TypecDataRole::Host)),
        PARTNER_TYPE_CABLE => (UsbRole::None, Some(TypecDataRole::Host)),
        PARTNER_TYPE_DFP => (UsbRole::Device, Some(TypecDataRole::Device)),
        _ => (UsbRole::None, None),
    }
}

/// A new UCSI connector's firmware node and port capability, before it
/// registers and its first state lands (`ucsi_register_port` up to
/// `typec_register_port`).
///
/// LINUX-GAP: no `dr_set` is installed, so `data_role` is read-only (0444)
/// on a UCSI port. `ucsi_dr_swap` sends SET_UOR through the PPM and waits
/// for the partner change; the PPM belongs to the UCSI task, which takes
/// no commands from outside it.
pub(crate) fn ucsi_connector_created(typec: &TypecConnector, connector: &Connector) {
    typec.set_fwnode(ucsi_find_fwnode(
        &Fwnode::Acpi(connector.ppm.clone()),
        connector.number,
    ));
    typec.set_capability(crate::typec_devices::ucsi_port_capability(connector));
}

/// Drive the connector's USB role switch from a published UCSI state:
/// `ucsi_register_port`'s role for a new connector (no USB data → none),
/// `ucsi_partner_change`'s on a connect or partner-type change (without
/// the `UCSI_USB4_IMPLIES_USB` quirk, which `ucsi_acpi` does not set, the
/// USB-data flag does not gate it). An unavailable connector — a
/// transport failure, not a detach — changes nothing.
///
/// Awaits the switch's provider, which may sleep, as Linux's connector
/// work does in `usb_role_switch_set_role`.
pub(crate) async fn ucsi_connector_changed(
    typec: &TypecConnector,
    previous: Option<&Connector>,
    connector: &Connector,
) {
    if !connector.available {
        return;
    }
    let (role, data_role) = ucsi_partner_roles(connector.partner_type);
    let role = match previous.filter(|p| p.available) {
        None => {
            if connector.usb {
                role
            } else {
                UsbRole::None
            }
        }
        Some(p)
            if p.connected != connector.connected || p.partner_type != connector.partner_type =>
        {
            role
        }
        Some(_) => return,
    };
    if let Some(data_role) = data_role {
        typec.set_typec_data_role(data_role);
    }
    match typec.set_usb_role(role).await {
        // Applied when the switch registers.
        Ok(()) | Err(EPROBE_DEFER) => {}
        Err(_) => {
            let _ = writeln!(
                narf_console::Writer,
                "ucsi: {}: con:{}: failed to set usb role:{}",
                connector.ppm,
                connector.number,
                usb_role_string(role)
            );
        }
    }
}

/// The port's current data role from the engine that owns the attach.
fn tcpm_data_role(port: &TcpmPort) -> Option<TypecDataRole> {
    let dfp = match port.state() {
        PortState::AttachedSnk => port.sink().is_dfp(),
        PortState::AttachedSrc => port.source().is_dfp(),
        _ => return None,
    };
    Some(if dfp {
        TypecDataRole::Host
    } else {
        TypecDataRole::Device
    })
}

/// `tcpm_set_roles` / `tcpm_mux_set`'s USB role for a DRD port: host while
/// the data role is host, device otherwise; `tcpm_reset_port` (detach,
/// error recovery) sets none. BIST changes nothing. Awaits the switch's
/// provider, which may sleep, as Linux's state machine does under
/// `port->lock`.
pub(crate) async fn tcpm_sync_usb_role(typec: &TypecConnector, port: &TcpmPort) {
    let role = match port.state() {
        PortState::Unattached | PortState::ErrorRecovery => UsbRole::None,
        PortState::AttachedSnk | PortState::AttachedSrc => match tcpm_data_role(port) {
            Some(TypecDataRole::Host) => UsbRole::Host,
            _ => UsbRole::Device,
        },
        PortState::Bist => return,
    };
    let _ = typec.set_usb_role(role).await;
}

/// `tcpm_dr_set` for a TCPC port: `-EAGAIN` (reported as EBUSY, see
/// `narf_drivers_extcon::usb_role::sysfs::store_error`) unless the
/// contract is ready, success when already in `role`, else a DR_Swap
/// request to the engine that owns the attach. NARF TCPC ports are DRD
/// and PD-capable, so Linux's `-EINVAL` / `-EOPNOTSUPP` cases do not arise.
///
/// LINUX-GAP: the swap is requested, not awaited — the TCPM task performs
/// it and the class data role follows when it completes, where Linux waits
/// up to `PD_ROLE_SWAP_TIMEOUT` and returns the swap's status. The op may
/// sleep, but NARF's PD engines report no swap outcome (Accept, Reject,
/// Wait) to wait for.
pub(crate) fn tcpm_dr_set(port: Arc<TcpmPort>) -> DrSetFn {
    Arc::new(move |role: TypecDataRole| {
        let port = port.clone();
        let swap: DrSetFuture = alloc::boxed::Box::pin(async move {
            // SRC_READY / SNK_READY.
            if !port.contract_live() {
                return Err(EAGAIN);
            }
            if tcpm_data_role(&port) == Some(role) {
                return Ok(());
            }
            let requested = match port.state() {
                PortState::AttachedSrc => port.initiate_dr_swap(),
                PortState::AttachedSnk => port.initiate_sink_dr_swap(),
                _ => false,
            };
            if requested {
                Ok(())
            } else {
                Err(EAGAIN)
            }
        });
        swap
    })
}
