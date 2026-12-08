// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI device-model change notifications for the sysfs projection.
//!
//! Linux publishes PCI functions and driver bindings through the driver
//! core: `device_add` / `device_del` create and remove
//! `/sys/devices/.../<BDF>`, `driver_sysfs_add` / `driver_sysfs_remove`
//! create the `driver` link and the driver directory's device link, and
//! `bus_add_driver` creates `/sys/bus/pci/drivers/<name>/`. NARF's bus
//! crate cannot depend on the filesystem, so the filesystem installs one
//! hook here and the bus reports each such change through it. Before the
//! hook is installed (early boot, before sysfs population) events are
//! dropped: the first population reads the whole state.

use narf_lib::sync::IrqSafeSpinLock;

use crate::device::BusDevice;

/// One PCI device-model change.
#[derive(Copy, Clone, Debug)]
pub enum PciEvent {
    /// A function was added to the registry (`pci_bus_add_device`).
    Added(BusDevice),
    /// A function was removed from the registry (`pci_destroy_dev`).
    Removed(BusDevice),
    /// A driver bound the function (`driver_bound`).
    Bound(BusDevice, &'static str),
    /// The function's driver was released (`__device_release_driver`).
    Unbound(BusDevice, &'static str),
    /// The set of registered PCI drivers changed (`bus_add_driver` /
    /// `bus_remove_driver`).
    DriversChanged,
}

/// Receiver of [`PciEvent`]s.
pub type PciEventHook = fn(&PciEvent);

static HOOK: IrqSafeSpinLock<Option<PciEventHook>> = IrqSafeSpinLock::new(None);

/// Install the device-model hook (the filesystem's sysfs projection).
pub fn set_hook(hook: PciEventHook) {
    *HOOK.lock() = Some(hook);
}

/// Report `event`. The hook runs with no bus lock held.
pub fn emit(event: PciEvent) {
    let hook = *HOOK.lock();
    if let Some(hook) = hook {
        hook(&event);
    }
}
