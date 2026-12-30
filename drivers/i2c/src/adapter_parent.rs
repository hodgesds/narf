// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux I2C adapter placement: drivers/i2c/busses/i2c-designware-common.c
// (i2c_dw_probe: device_set_node, adap->dev.parent),
// drivers/i2c/busses/i2c-designware-platdrv.c (dw_i2c_acpi_match),
// drivers/mfd/intel-lpss-acpi.c (intel_lpss_acpi_ids),
// drivers/acpi/acpi_platform.c (acpi_create_platform_device),
// drivers/i2c/busses/i2c-i801.c (i801_probe), drivers/i2c/busses/i2c-piix4.c
// (piix4_add_adapter, piix4_add_adapters_sb800), include/linux/acpi.h
// (acpi_use_parent_companion, acpi_preset_companion).
// Linux kernel credits: see LICENSES.md.

//! Where a bus driver puts its adapter: the parent device
//! (`adap->dev.parent`) under which `i2c_register_adapter` adds
//! `i2c-<N>`.
//!
//! The DesignWare drivers ([`crate::lpss`], [`crate::amd_fch`]) find their
//! controller by ACPI id. In Linux the ACPI scan makes that controller a
//! platform device (`acpi_create_platform_device`, named like its ACPI
//! device), the platform driver binds it, and `i2c_dw_probe` adds the
//! adapter under it. [`designware_parent`] is that device.
//!
//! The SMBus drivers ([`crate::i801`], [`crate::piix4`]) add their
//! adapters under the PCI function and give them an ACPI companion taken
//! from the function's: the function's own (`acpi_use_parent_companion`
//! in `i801_probe`), or its child with the port's `_ADR`
//! (`acpi_preset_companion` in `piix4_add_adapter`).
//! [`pci_function_companion`] reads the companion the PCI function was
//! bound to when sysfs added it; [`preset_companion`] finds the child.

use alloc::string::String;

use narf_aml::acpi_scan;
use narf_filesystem::sysfs::acpi_bus::{
    acpi_companion, acpi_platform_device, acpi_primary_physical_node,
};
use narf_filesystem::sysfs::{get_root, Kobject};
use narf_lib::tcb_arena::TcbArc;

/// The device at `path` below `/sys/devices`, when it is published.
pub(crate) fn devices_node(path: &str) -> Option<TcbArc<Kobject>> {
    let mut k = get_root().get_child("devices")?;
    for c in path.split('/').filter(|c| !c.is_empty()) {
        k = k.get_child(c)?;
    }
    Some(k)
}

/// `node`'s path below `/sys/devices`, the form
/// [`crate::I2cBus::sysfs_parent`] returns.
pub(crate) fn devices_relative(node: &Kobject) -> Option<String> {
    node.path().strip_prefix("/sys/devices/").map(String::from)
}

/// The Linux platform driver that binds a DesignWare controller with ACPI
/// id `hid` and adds its adapter: `i2c_designware` for the ids of
/// `dw_i2c_acpi_match`, `intel-lpss` for those of `intel_lpss_acpi_ids`.
/// `None` for an id no Linux DesignWare I2C driver claims.
pub(crate) fn designware_driver(hid: &str) -> Option<&'static str> {
    match hid {
        "80860F41" | "808622C1" | "AMD0010" | "AMDI0010" | "AMDI0019" | "AMDI0510" | "INT33C2"
        | "INT33C3" | "INT3432" | "INT3433" => Some("i2c_designware"),
        "INT3446" | "INT3447" | "INT34B7" | "INT34BA" => Some("intel-lpss"),
        _ => None,
    }
}

/// The parent of the adapter of the DesignWare controller at ACPI node
/// `handle`, id `hid`, as a path below `/sys/devices`: the controller's
/// platform device ([`acpi_platform_device`], bound to
/// [`designware_driver`]). When the ACPI device already has another
/// physical node (a PCI function), that node, as Linux creates no platform
/// device then. `None` (a parentless adapter) when there is neither.
///
/// LINUX-GAP: under `intel-lpss`, Linux adds the adapter below the MFD
/// cell `i2c_designware.<id>`, whose id is an allocation order across
/// every LPSS device; NARF has no such cell and uses the platform device.
/// An id that no Linux DesignWare I2C driver claims gets no platform
/// device of its own.
pub fn designware_parent(hid: &str, handle: &str) -> Option<String> {
    let node = designware_driver(hid)
        .and_then(|driver| acpi_platform_device(handle, driver))
        .or_else(|| acpi_primary_physical_node(handle))?;
    devices_relative(&node)
}

/// `ACPI_COMPANION(&pci_dev->dev)` of the PCI function at `path` below
/// `/sys/devices`: the namespace object it is bound to, `None` when it has
/// no companion or is not published.
pub fn pci_function_companion(path: &str) -> Option<String> {
    let node = devices_node(path)?;
    acpi_companion(&node)
}

/// `acpi_preset_companion(dev, parent, addr)`: the child of the ACPI device
/// of `parent` whose `_ADR` is `addr`, as `acpi_find_child_device(parent,
/// addr, false)` picks it among several. Reads the recorded scan.
pub fn preset_companion(parent: &str, addr: u64) -> Option<String> {
    let devices = acpi_scan::scanned()?;
    let parent = acpi_scan::find(&devices, parent)?;
    let child = acpi_scan::find_child_device(&devices, parent, addr, false)?;
    devices[child].handle.clone()
}

#[cfg(feature = "kernel-test")]
#[path = "adapter_parent_tests.rs"]
mod tests;
