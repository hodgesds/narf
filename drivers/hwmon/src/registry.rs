// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Global hwmon device registry.
//!
//! Two parallel registries:
//!
//! 1. [`REGISTRY`] — lightweight `RegisteredSensor` snapshots for early
//!    diagnostics (name / description / bus_loc).  Drivers push here during
//!    `Stage::Subsys` probe.
//!
//! 2. [`DEVICE_REGISTRY`] — live `Arc<dyn HwmonDevice>` objects, each with
//!    its [`HwmonId`] (Linux `hwmon_ida`: the lowest free id, the `N` of
//!    `/sys/class/hwmon/hwmon<N>`). The sysfs bridge (Stage::Late) publishes
//!    every device registered before it ran; a device registered after
//!    that is published by [`register_device`] itself, and
//!    [`unregister_device`] removes the device, its node and its id, as
//!    Linux `hwmon_device_register_with_info` / `hwmon_device_unregister`
//!    do at any time.
//!
//! Thread-safety: `IrqSafeSpinLock<Vec<_>>` (the vectors are small, < 16
//! entries on a typical laptop). No lock is held across sysfs work.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::sync::SharedRegistryLock;

/// Maximum number of sensor label strings per device kept in the
/// compact registry snapshot. Full label lists are returned via
/// `HwmonDevice::list_labels()`.
pub const MAX_LABELS_PER_DEVICE: usize = 32;

/// A static snapshot of a registered hwmon device.
#[derive(Debug)]
pub struct RegisteredSensor {
    /// Driver / chip name, e.g. `"k10temp"`.
    pub name: &'static str,
    /// Human-readable chip description.
    pub description: &'static str,
    /// PCI/ISA bus location, if applicable.
    pub bus_loc: &'static str,
}

/// A registered device's id (Linux `hwmon_ida`): the `N` of
/// `/sys/class/hwmon/hwmon<N>`, freed by [`unregister_device`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HwmonId(pub u32);

type Device = Arc<dyn crate::HwmonDevice + Send + Sync>;

/// Snapshots, tagged with the device id when registered together with
/// one ([`hwmon_device_register_with_info`]).
static REGISTRY: SharedRegistryLock<Vec<(Option<HwmonId>, RegisteredSensor)>> =
    SharedRegistryLock::new(Vec::new());

static DEVICE_REGISTRY: SharedRegistryLock<Vec<(HwmonId, Device)>> =
    SharedRegistryLock::new(Vec::new());

/// The sysfs bridge has run: later registrations publish themselves.
static BRIDGE_READY: AtomicBool = AtomicBool::new(false);

/// Register a hwmon device snapshot. Called from driver probe paths.
pub fn register(sensor: RegisteredSensor) {
    REGISTRY.lock().push((None, sensor));
}

/// Register a live hwmon device object (Linux
/// `hwmon_device_register_with_info`): it gets the lowest free id; once
/// the sysfs bridge has run, its `/sys/class/hwmon/hwmon<id>` node is
/// created here.
///
/// sysfs, the thermal governor and every other reader call through it, each in
/// its own domain: `dev` is shared memory (`narf_lib::sync::shared_arc`).
pub fn register_device(dev: Arc<dyn crate::HwmonDevice + Send + Sync>) -> HwmonId {
    narf_memory::debug_assert_shared(&*dev);
    let id = {
        let mut g = DEVICE_REGISTRY.lock();
        let id = (0u32..)
            .find(|n| !g.iter().any(|(id, _)| id.0 == *n))
            .unwrap_or(u32::MAX);
        g.push((HwmonId(id), dev.clone()));
        HwmonId(id)
    };
    // Pairs with `mark_bridge_ready`: either the bridge's snapshot
    // includes this device or this call sees the flag.
    if BRIDGE_READY.load(Ordering::SeqCst) {
        crate::sysfs_bridge::publish_device(id, dev.clone());
    }
    // `HWMON_C_REGISTER_TZ`: Devicetree thermal zones for its channels.
    crate::thermal_of::hwmon_thermal_register_sensors(id, &dev);
    // The thermal hand-off for devices registered after Stage::Late.
    crate::cooling::device_registered(id, &dev);
    id
}

/// [`register`] + [`register_device`] under one id, so
/// [`unregister_device`] removes the snapshot too (Linux
/// `hwmon_device_register_with_info(dev, name, ...)`: the name belongs
/// to the hwmon device).
pub fn hwmon_device_register_with_info(
    sensor: RegisteredSensor,
    dev: Arc<dyn crate::HwmonDevice + Send + Sync>,
) -> HwmonId {
    let id = register_device(dev);
    REGISTRY.lock().push((Some(id), sensor));
    id
}

/// Linux `hwmon_device_unregister`: drop the device and the snapshot
/// registered with it, unregister its fans from the thermal governor,
/// remove `/sys/class/hwmon/hwmon<id>` (with its KOBJ_REMOVE uevent) if
/// the bridge published it, and free the id. `false` for an unknown id.
pub fn unregister_device(id: HwmonId) -> bool {
    let removed = {
        let mut g = DEVICE_REGISTRY.lock();
        let before = g.len();
        g.retain(|(i, _)| *i != id);
        g.len() != before
    };
    if !removed {
        return false;
    }
    REGISTRY.lock().retain(|(i, _)| *i != Some(id));
    crate::thermal_of::device_unregistered(id);
    crate::cooling::device_unregistered(id);
    if BRIDGE_READY.load(Ordering::SeqCst) {
        crate::sysfs_bridge::unpublish_device(id);
    }
    true
}

/// The bridge is about to publish the registry (`populate_hwmon_class`).
pub(crate) fn mark_bridge_ready() {
    BRIDGE_READY.store(true, Ordering::SeqCst);
}

/// Returns a snapshot of all registered hwmon devices. The returned
/// `Vec` is owned by the caller; the registry lock is held only
/// for the duration of the clone.
pub fn sensors() -> Vec<RegisteredSensor> {
    // RegisteredSensor contains only &'static strs, which are Copy.
    // We cannot derive Copy (Vec doesn't implement it), but we can
    // reconstruct the entries manually.
    let g = REGISTRY.lock();
    g.iter()
        .map(|(_, s)| RegisteredSensor {
            name: s.name,
            description: s.description,
            bus_loc: s.bus_loc,
        })
        .collect()
}

/// The live device registered under `id`.
pub fn device(id: HwmonId) -> Option<Device> {
    DEVICE_REGISTRY
        .lock()
        .iter()
        .find(|(i, _)| *i == id)
        .map(|(_, d)| d.clone())
}

/// Returns clones of all live device Arcs, in registration order.
///
/// The registry lock is held only for the duration of the clone.
/// Used by the sysfs bridge (Stage::Late) to build `AttrShow` closures.
pub fn devices() -> Vec<Arc<dyn crate::HwmonDevice + Send + Sync>> {
    DEVICE_REGISTRY
        .lock()
        .iter()
        .map(|(_, d)| d.clone())
        .collect()
}

/// Every live device with its id, in registration order.
pub fn devices_with_ids() -> Vec<(HwmonId, Arc<dyn crate::HwmonDevice + Send + Sync>)> {
    DEVICE_REGISTRY.lock().clone()
}

/// Number of registered device snapshots.
pub fn count() -> usize {
    REGISTRY.lock().len()
}

/// Number of registered live device objects.
pub fn device_count() -> usize {
    DEVICE_REGISTRY.lock().len()
}

/// Clear both device registries and forget that the bridge ran (the next
/// registrations wait for `populate_hwmon_class` again). TEST USE ONLY.
#[doc(hidden)]
pub fn __reset_devices_for_test() {
    REGISTRY.lock().clear();
    DEVICE_REGISTRY.lock().clear();
    BRIDGE_READY.store(false, Ordering::SeqCst);
    crate::thermal_of::__reset_for_test();
    crate::cooling::reset();
}
