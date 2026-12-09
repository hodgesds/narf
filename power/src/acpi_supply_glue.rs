// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI battery / AC device placement: drivers/acpi/battery.c
// (acpi_battery_probe, sysfs_add_battery), drivers/acpi/ac.c
// (acpi_ac_probe) and drivers/acpi/scan.c (acpi_default_enumeration).
// Linux kernel credits: see LICENSES.md.

//! Where the ACPI battery and AC devices sit in sysfs.
//!
//! Each driver is a platform driver bound to the platform
//! device the ACPI scan creates for its device object
//! (`acpi_default_enumeration` → `acpi_create_platform_device`), so that
//! device exists, with `firmware_node` to its companion. Then:
//!
//! - battery (`sysfs_add_battery`): `power_supply_register(&battery->
//!   device->dev, …)` parents the supply on the ACPI device,
//!   `…/PNP0C0A:00/power_supply/BAT0`;
//! - AC (`acpi_ac_probe`): `devm_power_supply_register(&pdev->dev, …)`
//!   parents it on the platform device, `…/ACPI0003:00/power_supply/AC`.
//!
//! A supply whose namespace object has no ACPI device in sysfs (no scan
//! published it) keeps a parentless directory in `/sys/class/power_supply`.

use alloc::sync::Arc;

use narf_filesystem::sysfs::acpi_bus::{acpi_device_kobj, acpi_platform_device};
use narf_filesystem::sysfs::class_glue::class_device_with_parent;
use narf_filesystem::sysfs::{class_device_register, class_register, Kobject};

/// `platform_driver.driver.name` of each driver.
const BATTERY_DRIVER: &str = "acpi-battery";
const AC_DRIVER: &str = "ac";

/// A supply with no parent device: `/sys/class/power_supply/<name>`.
fn parentless_supply(name: &str) -> Arc<Kobject> {
    let kobj = class_device_register(class_register("power_supply"), name);
    kobj.add_symlink("subsystem", "../../../class/power_supply");
    kobj
}

/// The `power_supply` device directory of the battery of namespace object
/// `handle`, named `name`.
pub(crate) fn battery_supply_dir(handle: &str, name: &str) -> Arc<Kobject> {
    let _ = acpi_platform_device(handle, BATTERY_DRIVER);
    match acpi_device_kobj(handle) {
        Some(adev) => class_device_with_parent(&adev, "power_supply", name),
        None => parentless_supply(name),
    }
}

/// The `power_supply` device directory of the AC adapter of namespace
/// object `handle`, named `name`.
pub(crate) fn ac_supply_dir(handle: &str, name: &str) -> Arc<Kobject> {
    match acpi_platform_device(handle, AC_DRIVER) {
        Some(pdev) => class_device_with_parent(&pdev, "power_supply", name),
        None => parentless_supply(name),
    }
}

#[cfg(feature = "kernel-test")]
#[path = "acpi_supply_glue_tests.rs"]
mod tests;
