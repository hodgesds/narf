// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Type-C connector global registry.
//!
//! Separate from `class::REGISTRY` (which stores `Arc<dyn ExtconDevice>`)
//! so that the sysfs bridge can access `TypecConnector`-specific fields
//! (orientation, power/data roles, alt modes) without a downcast.
//!
//! Linux analogue: the list of `typec_port` objects maintained by
//! `drivers/usb/typec/class.c` (`typec_register_port()` / the
//! `typec_port_list` hidden inside the class).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use crate::class::ExtconDevice;
use crate::typec::{TypecConnector, TypecMux};

/// All registered Type-C connector instances.
///
/// Linux analogue: the per-class device list maintained by the
/// driver model under `struct class typec_class` in
/// `drivers/usb/typec/class.c`.
pub static TYPEC_REGISTRY: IrqSafeSpinLock<Vec<Arc<TypecConnector>>> =
    IrqSafeSpinLock::new(Vec::new());

/// Board-registered Type-C muxes, keyed by connector name.
///
/// Linux analogue: the mux devices registered by their own drivers
/// via `typec_mux_register()` (`drivers/usb/typec/mux.c:435`) and
/// looked up by the port via `fwnode_typec_mux_get()` (mux.c:320),
/// which matches on the firmware-node connection. NARF has no
/// firmware-node graph, so the connector's stable name (e.g.
/// `typec-usb-c0`) is the key: board code registers its mux under
/// the name of the connector it serves, and the TCPC publication
/// path binds it. A connector with no registered mux keeps
/// `mux: None` — no mux is invented, and no board wiring is
/// assumed.
pub static MUX_REGISTRY: IrqSafeSpinLock<Vec<(&'static str, Arc<dyn TypecMux>)>> =
    IrqSafeSpinLock::new(Vec::new());

/// Register a mux for the connector named `connector_name`.
///
/// Board code calls this during init, before the TCPC path
/// publishes the connector; a later registration for the same
/// name supersedes the earlier one. Linux analogue:
/// `typec_mux_register()` (mux.c:435) — the mux driver registers
/// itself, and the port looks it up by connection.
pub fn register_mux(connector_name: &'static str, mux: Arc<dyn TypecMux>) {
    let mut registry = MUX_REGISTRY.lock();
    if let Some(slot) = registry
        .iter_mut()
        .find(|(name, _)| *name == connector_name)
    {
        slot.1 = mux;
    } else {
        registry.push((connector_name, mux));
    }
}

/// Look up the mux registered for the connector named
/// `connector_name`, if any. `None` means no board mux serves
/// this connector — the Linux `fwnode_typec_mux_get()` NULL case.
pub fn lookup_mux(connector_name: &str) -> Option<Arc<dyn TypecMux>> {
    MUX_REGISTRY
        .lock()
        .iter()
        .find(|(name, _)| *name == connector_name)
        .map(|(_, mux)| mux.clone())
}

/// Bind the board-registered mux for this connector, if one
/// exists; a connector with no registered mux is left unbound.
///
/// This is the TCPC publication binding: the TCPC path owns PD
/// policy and the mux, so it binds at publication
/// (`publish_tcpc_connector`). The UCSI path deliberately never
/// calls this — firmware owns PD policy and the mux on ACPI
/// laptops, and Linux UCSI never touches a mux (zero `mux`
/// matches in `drivers/usb/typec/ucsi/ucsi.c`).
pub fn bind_mux(conn: &Arc<TypecConnector>) {
    if let Some(mux) = lookup_mux(conn.name()) {
        conn.set_mux(mux);
    }
}

/// Register a `TypecConnector`, making it visible to the sysfs bridge
/// and any future in-kernel consumers.
///
/// Callers typically also call `crate::class::register(conn.clone())`
/// if they want the connector to appear in the extcon registry as well.
///
/// Linux analogue: `typec_register_port()` (class.c).
pub fn typec_register(conn: Arc<TypecConnector>) {
    TYPEC_REGISTRY.lock().push(conn);
}

/// Return the number of registered Type-C connectors.
pub fn typec_count() -> usize {
    TYPEC_REGISTRY.lock().len()
}

/// Bring connectors whose USB role switch lookup was deferred in line with
/// a switch that has just registered: every connector that asked for a
/// role, has a firmware node and holds no switch yet repeats its last
/// request. Linux re-probes the deferred port driver instead.
pub fn retry_deferred_role_switches() {
    let pending: Vec<Arc<TypecConnector>> = TYPEC_REGISTRY
        .lock()
        .iter()
        .filter(|c| c.fwnode().is_some() && c.usb_role_switch().is_none())
        .cloned()
        .collect();
    for conn in pending {
        if let Some(role) = conn.requested_usb_role() {
            let _ = conn.set_usb_role(role);
        }
    }
}
