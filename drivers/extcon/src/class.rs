// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Extcon class — `ExtconDevice` trait, global registry and the
//! `/sys/class/extcon` devices.
//!
//! Linux ref: `drivers/extcon/extcon.c`:
//! - `extcon_dev_register()` → [`register`] / [`register_with_parent`]
//! - `extcon_dev_unregister()` → [`unregister`]
//! - `extcon_sync()` → [`sync`]
//! - `extcon_get_state()` → [`ExtconDevice::cable_state`]
//! - `extcon_register_notifier()` → [`ExtconDevice::subscribe`]
//!
//! A registered device is published at once as `extcon<N>` (the lowest
//! free number, `extcon_dev_ids`) under its parent's `extcon/` directory,
//! or `/sys/devices/virtual/extcon` without one, with `name`, `state`,
//! `cable.<i>/{name,state}`, the `subsystem` link and the
//! `/sys/class/extcon` link, and `KOBJ_ADD`. Each cable state change sends
//! `KOBJ_CHANGE` with `NAME=` and `STATE=`; unregistering sends
//! `KOBJ_REMOVE`.
//!
//! Design differences from Linux:
//! - The registry is a global `IrqSafeSpinLock<Vec<Arc<dyn
//!   ExtconDevice>>>` rather than a kernel-linked list.
//! - Subscribers are `Arc<dyn ExtconEventSink>` objects stored per
//!   device; no blocking notifiers.
//!
//! LINUX-GAPs:
//! - `name` is the provider's NARF name: Linux uses the parent device's
//!   name, and NARF's Type-C connectors have no parent device node yet,
//!   so they sit under `/sys/devices/virtual/extcon` (Linux refuses a
//!   parentless extcon device).
//! - No `mutually_exclusive/` (no NARF provider declares exclusions) and
//!   no `power/`.
//! - Cables without a Linux `EXTCON_*` id ([`Cable::extcon_name`]) are not
//!   shown.

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::sysfs::{
    class_register, get_or_create_child, get_root, kobject_add_attr, kobject_add_uevent_attr,
    kobject_emit_uevent, kobject_emit_uevent_env, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::SharedRegistryLock;

use crate::cable::Cable;
use crate::fwnode::relative_link;

// ── Event sink (subscriber) ────────────────────────────────────────

/// Callback interface for cable-state changes.
///
/// Called from whatever context updates the connector's cable state.
/// Implementations must be fast and non-blocking (no alloc, no
/// sleeping, no lock hierarchy violations).
pub trait ExtconEventSink: Send + Sync {
    /// Called when `cable`'s attached state changes to `attached`.
    fn on_cable_change(&self, device: &str, cable: Cable, attached: bool);
}

// ── ExtconDevice trait ─────────────────────────────────────────────

/// An external connector device.
///
/// Implemented by platform connectors, USB-C ports, audio-jack
/// detection circuits, etc.
///
/// Linux analogue: `struct extcon_dev` + the `extcon_get_state` /
/// `extcon_update_state` public API in `drivers/extcon/extcon.c`.
pub trait ExtconDevice: Send + Sync {
    /// Stable name for diagnostics, e.g. `"extcon0"` or
    /// `"typec-port0"`.
    fn name(&self) -> &str;

    /// The cables this device can ever report. Static; doesn't
    /// change after registration. Corresponds to
    /// `extcon_dev::supported_cable[]` (Linux extcon.c line ~134).
    fn supported_cables(&self) -> &[Cable];

    /// Current attachment state for `cable`. Returns `false` for
    /// cables not in `supported_cables()`.
    fn cable_state(&self, cable: Cable) -> bool;

    /// Register a subscriber. The extcon device calls
    /// `sink.on_cable_change(…)` whenever a cable's state changes.
    fn subscribe(&self, sink: Arc<dyn ExtconEventSink>);
}

// ── Global registry ────────────────────────────────────────────────

/// All registered extcon devices.
///
/// Linux analogue: `extcon_dev_list` (a kernel-linked list in
/// `drivers/extcon/extcon.c`).
pub static REGISTRY: SharedRegistryLock<Vec<Arc<dyn ExtconDevice>>> =
    SharedRegistryLock::new(Vec::new());

/// Register an extcon device, making it visible to the rest of the
/// kernel and publishing it as `/sys/class/extcon/extcon<N>`.
///
/// Linux analogue: `extcon_dev_register()` (extcon.c).
pub fn register(dev: Arc<dyn ExtconDevice>) {
    register_with_parent(dev, None);
}

/// [`register`] below the provider's device node, which then holds the
/// class device in its `extcon/` directory and is its `device` link.
pub fn register_with_parent(dev: Arc<dyn ExtconDevice>, parent: Option<TcbArc<Kobject>>) {
    // Notified by its driver, read by sysfs and by the consumers of its
    // cables, each in its own domain.
    narf_memory::debug_assert_shared(&*dev);
    let _shared = SharedAllocScope::enter();
    REGISTRY.lock().push(dev.clone());
    let stale = take_stale();
    let id = {
        let mut devices = DEVICES.lock();
        if devices.iter().any(|e| same(&*e.dev, &*dev)) {
            None
        } else {
            // ida_alloc(&extcon_dev_ids): the lowest free number, taken
            // under the lock.
            let id = (0u32..)
                .find(|i| !devices.iter().any(|e| e.id == *i))
                .unwrap_or(0);
            devices.push(ClassEntry {
                dev: dev.clone(),
                id,
                parent: parent.clone(),
                node: None,
            });
            Some(id)
        }
    };
    for entry in stale {
        unpublish(entry);
    }
    if let Some(id) = id {
        let node = publish(&dev, id, parent.as_ref());
        attach_node(&*dev, node, parent.as_ref());
    }
}

/// Look up an extcon device by name. Returns `None` if no device
/// with that name is registered.
pub fn lookup(name: &str) -> Option<Arc<dyn ExtconDevice>> {
    REGISTRY.lock().iter().find(|d| d.name() == name).cloned()
}

/// Return the number of registered extcon devices.
pub fn device_count() -> usize {
    REGISTRY.lock().len()
}

/// Unregister an extcon device: it leaves the registry, its class device
/// leaves sysfs with `KOBJ_REMOVE`, and its number is free again.
///
/// Linux analogue: `extcon_dev_unregister()` (extcon.c).
pub fn unregister(dev: &dyn ExtconDevice) {
    REGISTRY.lock().retain(|d| !same(&**d, dev));
    let entry = {
        let mut devices = DEVICES.lock();
        devices
            .iter()
            .position(|e| same(&*e.dev, dev))
            .map(|i| devices.remove(i))
    };
    if let Some(entry) = entry {
        unpublish(entry);
    }
}

/// `extcon_sync`: announce `cable`'s new state on `dev`'s class device with
/// `KOBJ_CHANGE`, `NAME=<name>` and `STATE=<state>` (the `state` attribute
/// without its last newline). Providers call this after a cable changes;
/// [`crate::typec::TypecConnector::update_cable_state`] does. A device
/// that is not registered, or a cable it does not show, sends nothing.
pub fn sync(dev: &dyn ExtconDevice, cable: Cable) {
    if cable.extcon_name().is_none() || !dev.supported_cables().contains(&cable) {
        return;
    }
    let node = DEVICES
        .lock()
        .iter()
        .find(|e| same(&*e.dev, dev))
        .and_then(|e| e.node.clone());
    let Some(node) = node else {
        return;
    };
    let name = dev.name().to_string();
    let state = state_show(dev);
    let state = state.strip_suffix('\n').unwrap_or(&state);
    kobject_emit_uevent_env(
        &node,
        UeventAction::Change,
        &[("NAME", name.as_str()), ("STATE", state)],
    );
}

/// The class number of a registered device (`extcon_dev.id`: it is
/// `extcon<id>`), or `None` when `dev` is not registered.
pub fn device_id(dev: &dyn ExtconDevice) -> Option<u32> {
    DEVICES
        .lock()
        .iter()
        .find(|e| same(&*e.dev, dev))
        .map(|e| e.id)
}

/// `extcon_class_init`: `/sys/class/extcon` exists with or without
/// devices.
pub fn class_init() {
    let _ = class_dir();
}

/// Publish again every registered device whose sysfs node is gone (a test
/// that reset sysfs). Devices still in the tree are left alone, and
/// devices dropped from [`REGISTRY`] directly are unpublished.
pub fn republish_all() {
    class_init();
    for entry in take_stale() {
        unpublish(entry);
    }
    let entries: Vec<ClassEntry> = DEVICES.lock().clone();
    for entry in entries {
        if entry
            .node
            .as_ref()
            .is_some_and(crate::typec::devices::is_attached)
        {
            continue;
        }
        let node = publish(&entry.dev, entry.id, entry.parent.as_ref());
        attach_node(&*entry.dev, node, entry.parent.as_ref());
    }
}

/// Unregister every device and empty the registry.
#[doc(hidden)]
pub fn __reset_for_test() {
    REGISTRY.lock().clear();
    let entries = core::mem::take(&mut *DEVICES.lock());
    for entry in entries {
        unpublish(entry);
    }
}

// ── Class devices ──────────────────────────────────────────────────

/// A registered device's class state (`extcon_dev.id`, `.dev`).
#[derive(Clone)]
struct ClassEntry {
    dev: Arc<dyn ExtconDevice>,
    id: u32,
    parent: Option<TcbArc<Kobject>>,
    node: Option<TcbArc<Kobject>>,
}

static DEVICES: SharedRegistryLock<Vec<ClassEntry>> = SharedRegistryLock::new(Vec::new());

/// Whether `a` and `b` are the same device object.
fn same(a: &dyn ExtconDevice, b: &dyn ExtconDevice) -> bool {
    core::ptr::eq(
        a as *const dyn ExtconDevice as *const (),
        b as *const dyn ExtconDevice as *const (),
    )
}

/// Class entries whose device is no longer in [`REGISTRY`] (a caller
/// cleared it directly), taken out of the class.
fn take_stale() -> Vec<ClassEntry> {
    let registry: Vec<Arc<dyn ExtconDevice>> = REGISTRY.lock().clone();
    let mut devices = DEVICES.lock();
    let mut stale = Vec::new();
    let mut i = 0;
    while i < devices.len() {
        if registry.iter().any(|d| same(&**d, &*devices[i].dev)) {
            i += 1;
        } else {
            stale.push(devices.remove(i));
        }
    }
    stale
}

/// Record `node` as `dev`'s class device, or drop it again if `dev` was
/// unregistered meanwhile.
fn attach_node(dev: &dyn ExtconDevice, node: TcbArc<Kobject>, parent: Option<&TcbArc<Kobject>>) {
    let orphan = {
        let mut devices = DEVICES.lock();
        match devices.iter_mut().find(|e| same(&*e.dev, dev)) {
            Some(e) => {
                e.node = Some(node);
                None
            }
            None => Some(node),
        }
    };
    if let Some(node) = orphan {
        remove_node(&node, parent);
    }
}

fn class_dir() -> TcbArc<Kobject> {
    class_register("extcon")
}

fn virtual_container() -> TcbArc<Kobject> {
    let devices = get_or_create_child(&get_root(), "devices");
    let virt = get_or_create_child(&devices, "virtual");
    get_or_create_child(&virt, "extcon")
}

/// The cables `dev` shows in sysfs: its supported cables that have a Linux
/// name, in order (`cable.<i>` numbering).
fn shown_cables(dev: &dyn ExtconDevice) -> Vec<Cable> {
    dev.supported_cables()
        .iter()
        .copied()
        .filter(|c| c.extcon_name().is_some())
        .collect()
}

/// `state_show`: `NAME=0|1` per shown cable, or the bare state (`0`) for a
/// device that shows none.
fn state_show(dev: &dyn ExtconDevice) -> String {
    let cables = shown_cables(dev);
    if cables.is_empty() {
        return String::from("0\n");
    }
    let mut out = String::new();
    for cable in cables {
        out.push_str(&format!(
            "{}={}\n",
            cable.extcon_name().unwrap_or_default(),
            u8::from(dev.cable_state(cable))
        ));
    }
    out
}

/// `device_register` of `extcon<id>`: the node with `uevent` (empty: no
/// device number, no named type), `subsystem`, `device`, `name`, `state`
/// and the `cable.<i>` groups, the class link, then `KOBJ_ADD`.
fn publish(
    dev: &Arc<dyn ExtconDevice>,
    id: u32,
    parent: Option<&TcbArc<Kobject>>,
) -> TcbArc<Kobject> {
    let class = class_dir();
    // get_device_parent: the parent's `extcon/` glue directory.
    let container = match parent {
        Some(p) => get_or_create_child(p, "extcon"),
        None => virtual_container(),
    };
    let name = format!("extcon{id}");
    container.remove_child(&name);
    let node = Kobject::new_child(container, name.clone());
    kobject_add_uevent_attr(&node, String::new());
    node.add_symlink("subsystem", relative_link(&node, &class));
    if let Some(p) = parent {
        node.add_symlink("device", relative_link(&node, p));
    }
    let weak = Arc::downgrade(dev);
    kobject_add_attr(&node, "name", move || {
        weak.upgrade()
            .map(|d| format!("{}\n", d.name()))
            .unwrap_or_default()
    });
    let weak = Arc::downgrade(dev);
    kobject_add_attr(&node, "state", move || {
        weak.upgrade().map(|d| state_show(&*d)).unwrap_or_default()
    });
    for (index, cable) in shown_cables(&**dev).into_iter().enumerate() {
        let group = Kobject::new_child(node.clone(), format!("cable.{index}"));
        let cable_name = cable.extcon_name().unwrap_or_default();
        kobject_add_attr(&group, "name", move || format!("{cable_name}\n"));
        let weak = Arc::downgrade(dev);
        kobject_add_attr(&group, "state", move || {
            weak.upgrade()
                .map(|d| format!("{}\n", u8::from(d.cable_state(cable))))
                .unwrap_or_default()
        });
    }
    class.add_symlink(name, relative_link(&class, &node));
    kobject_emit_uevent(&node, UeventAction::Add);
    node
}

/// `device_unregister` of an entry's class device.
fn unpublish(entry: ClassEntry) {
    if let Some(node) = entry.node {
        remove_node(&node, entry.parent.as_ref());
    }
}

/// `KOBJ_REMOVE`, the class link, the node, and an emptied glue
/// directory. A node a sysfs reset already dropped is left alone.
fn remove_node(node: &TcbArc<Kobject>, parent: Option<&TcbArc<Kobject>>) {
    if !crate::typec::devices::is_attached(node) {
        return;
    }
    kobject_emit_uevent(node, UeventAction::Remove);
    class_dir().remove_symlink(node.name());
    let container = match parent {
        Some(p) => p.get_child("extcon"),
        None => Some(virtual_container()),
    };
    let Some(container) = container else {
        return;
    };
    container.remove_child(node.name());
    // cleanup_glue_dir.
    if let Some(p) = parent {
        if container.child_names().is_empty() {
            p.remove_child("extcon");
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "class_tests.rs"]
mod tests;
