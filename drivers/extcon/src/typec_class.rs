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

use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::SharedRegistryLock;

use crate::class::ExtconDevice;
use crate::typec::{TypecConnector, TypecMux};
use narf_lib::tcb_arena::TcbArc;

/// All registered Type-C connector instances.
///
/// Linux analogue: the per-class device list maintained by the
/// driver model under `struct class typec_class` in
/// `drivers/usb/typec/class.c`.
pub static TYPEC_REGISTRY: SharedRegistryLock<Vec<Arc<TypecConnector>>> =
    SharedRegistryLock::new(Vec::new());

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
pub static MUX_REGISTRY: SharedRegistryLock<Vec<(&'static str, Arc<dyn TypecMux>)>> =
    SharedRegistryLock::new(Vec::new());

/// Register a mux for the connector named `connector_name`.
///
/// Board code calls this during init, before the TCPC path
/// publishes the connector; a later registration for the same
/// name supersedes the earlier one. Linux analogue:
/// `typec_mux_register()` (mux.c:435) — the mux driver registers
/// itself, and the port looks it up by connection.
pub fn register_mux(connector_name: &'static str, mux: Arc<dyn TypecMux>) {
    narf_memory::debug_assert_shared(&*mux);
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

/// Register a `TypecConnector` as a Type-C port: it gets the lowest free
/// port number (`typec_index_ida`), joins the registry and is published
/// at once as `/sys/class/typec/port<N>` with `KOBJ_ADD`. The port driver
/// sets the capability ([`TypecConnector::set_capability`]) and operations
/// first. Registering the same object twice is a no-op.
///
/// Callers typically also call `crate::class::register(conn.clone())`
/// if they want the connector to appear in the extcon registry as well.
///
/// Linux analogue: `typec_register_port()` (class.c).
pub fn typec_register(conn: Arc<TypecConnector>) {
    typec_register_with_parent(conn, None);
}

/// [`typec_register`] below the port controller's device node, which then
/// holds the port in its `typec/` directory.
pub fn typec_register_with_parent(
    conn: Arc<TypecConnector>,
    parent: Option<TcbArc<narf_filesystem::sysfs::Kobject>>,
) {
    // The port driver, sysfs and the alternate modes use it, each in its own
    // domain.
    narf_memory::debug_assert_shared(&*conn);
    let _shared = SharedAllocScope::enter();
    {
        let mut registry = TYPEC_REGISTRY.lock();
        if registry.iter().any(|c| Arc::ptr_eq(c, &conn)) {
            return;
        }
        // The number is taken under the registry lock, so two ports
        // registering at once cannot pick the same one.
        let used: Vec<u32> = registry.iter().filter_map(|c| c.class_id()).collect();
        let id = (0u32..).find(|i| !used.contains(i)).unwrap_or(0);
        crate::typec::devices::assign_port(&conn, id, parent);
        registry.push(conn.clone());
    }
    crate::typec::devices::publish_port(&conn);
}

/// Unregister a port (`typec_unregister_port`): its partner, cable and
/// plugs and then the port leave sysfs with `KOBJ_REMOVE`, and its number
/// is free again.
pub fn typec_unregister(conn: &Arc<TypecConnector>) {
    TYPEC_REGISTRY.lock().retain(|c| !Arc::ptr_eq(c, conn));
    crate::typec::devices::unpublish_port(conn);
}

/// `typec_init`'s `usb_power_delivery_init`, `bus_register(&typec_bus)`
/// and `class_register(&typec_class)`: `/sys/class/usb_power_delivery`,
/// `/sys/bus/typec` and `/sys/class/typec` exist with or without ports.
pub fn typec_init() {
    crate::typec::usb_power_delivery::usb_power_delivery_init();
    crate::typec::bus::typec_bus_init();
    let _ = crate::typec::devices::class_dir();
}

/// Publish again every registered port whose sysfs node is gone (a test
/// that reset sysfs), with its partner, cable and plugs. Ports still in the
/// tree are left alone.
pub fn republish_all() {
    typec_init();
    let ports: Vec<Arc<TypecConnector>> = TYPEC_REGISTRY.lock().clone();
    for conn in &ports {
        crate::typec::devices::republish_if_stale(conn);
    }
}

/// Unregister every port and empty the registry.
#[doc(hidden)]
pub fn __reset_for_test() {
    let ports: Vec<Arc<TypecConnector>> = core::mem::take(&mut *TYPEC_REGISTRY.lock());
    for conn in &ports {
        crate::typec::devices::unpublish_port(conn);
    }
    crate::typec::usb_power_delivery::__reset_for_test();
}

/// Return the number of registered Type-C connectors.
pub fn typec_count() -> usize {
    TYPEC_REGISTRY.lock().len()
}

/// Bring connectors whose USB role switch lookup was deferred in line with
/// a switch that has just registered: each such connector repeats its last
/// request, once. Linux re-probes the deferred port driver instead.
///
/// Called by the registering provider; the sets run as class work
/// ([`crate::usb_role::install_work_spawner`]), not in the provider's
/// probe, because the switch's `set` may sleep.
pub fn retry_deferred_role_switches() {
    let ports: Vec<Arc<TypecConnector>> = TYPEC_REGISTRY.lock().clone();
    if ports.iter().any(|c| c.usb_role_deferred()) {
        crate::usb_role::run_work(alloc::boxed::Box::pin(apply_deferred_role_switches()));
    }
}

/// The work [`retry_deferred_role_switches`] starts: every registered
/// connector whose last lookup deferred repeats its last request. A
/// connector is claimed once per deferral, so concurrent runs never repeat
/// a set.
pub async fn apply_deferred_role_switches() {
    let ports: Vec<Arc<TypecConnector>> = TYPEC_REGISTRY.lock().clone();
    for conn in ports {
        if let Some(role) = conn.take_deferred_usb_role() {
            let _ = conn.set_usb_role(role).await;
        }
    }
}
