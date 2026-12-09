// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux I2C adapter placement: drivers/i2c/busses/i2c-designware-common.c
// (i2c_dw_probe: device_set_node, adap->dev.parent),
// drivers/i2c/busses/i2c-designware-platdrv.c (dw_i2c_acpi_match),
// drivers/mfd/intel-lpss-acpi.c (intel_lpss_acpi_ids),
// drivers/acpi/acpi_platform.c (acpi_create_platform_device).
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

use alloc::string::String;
use alloc::sync::Arc;

use narf_filesystem::sysfs::acpi_bus::{acpi_platform_device, acpi_primary_physical_node};
use narf_filesystem::sysfs::{get_root, Kobject};

/// The device at `path` below `/sys/devices`, when it is published.
pub(crate) fn devices_node(path: &str) -> Option<Arc<Kobject>> {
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

#[cfg(feature = "kernel-test")]
#[path = "adapter_parent_tests.rs"]
mod tests;
