// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI battery / AC / thermal device placement: drivers/acpi/battery.c
// (acpi_battery_probe, sysfs_add_battery), drivers/acpi/ac.c
// (acpi_ac_probe), drivers/acpi/thermal.c (acpi_thermal_probe,
// acpi_thermal_zone_sysfs_add) and drivers/acpi/scan.c
// (acpi_default_enumeration).
// Linux kernel credits: see LICENSES.md.

//! Where the ACPI battery, AC and thermal-zone devices sit in sysfs.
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
//!   parents it on the platform device, `…/ACPI0003:00/power_supply/AC`;
//! - thermal (`acpi_thermal_zone_sysfs_add`): the ACPI device links
//!   `thermal_zone` to the zone, the zone links `device` back.
//!
//! A supply whose namespace object has no ACPI device in sysfs (no scan
//! published it) keeps a parentless directory in `/sys/class/power_supply`.

use narf_filesystem::sysfs::acpi_bus::{acpi_device_kobj, acpi_platform_device};
use narf_filesystem::sysfs::class_glue::{class_device_with_parent, sysfs_create_link};
use narf_filesystem::sysfs::{class_device_register, class_register, kobject_emit_uevent, Kobject};
use narf_filesystem::uevent::UeventAction;
use narf_lib::tcb_arena::TcbArc;

/// `platform_driver.driver.name` of each driver.
const BATTERY_DRIVER: &str = "acpi-battery";
const AC_DRIVER: &str = "ac";
const THERMAL_DRIVER: &str = "acpi-thermal";

/// A supply with no parent device: `/sys/class/power_supply/<name>`;
/// `None` when the class already has a device of that name.
fn parentless_supply(name: &str) -> Option<TcbArc<Kobject>> {
    let class = class_register("power_supply");
    if class.get_symlink(name).is_some() || class.get_child(name).is_some() {
        return None;
    }
    let kobj = class_device_register(class, name);
    kobj.add_symlink("subsystem", "../../../class/power_supply");
    Some(kobj)
}

/// The `power_supply` device directory of the battery of namespace object
/// `handle`, named `name`; `None` when the class already has another
/// supply of that name (`power_supply_register` fails with `-EEXIST`).
/// A battery with an ACPI device gets that device's wakeup source, as
/// `acpi_battery_add` does once its supply is registered
/// (`device_init_wakeup(&device->dev, 1)`).
pub(crate) fn battery_supply_dir(handle: &str, name: &str) -> Option<TcbArc<Kobject>> {
    let _ = acpi_platform_device(handle, BATTERY_DRIVER);
    match acpi_device_kobj(handle) {
        Some(adev) => {
            let dir = class_device_with_parent(&adev, "power_supply", name)?;
            let _ = narf_bus::wakeup::acpi_device_init_wakeup(adev.name(), true);
            Some(dir)
        }
        None => parentless_supply(name),
    }
}

/// `power_supply_unregister` of the battery supply `node` that
/// [`battery_supply_dir`] placed for namespace object `handle`:
/// `KOBJ_REMOVE`, the `/sys/class/power_supply` link, the directory, and
/// the ACPI device's `power_supply` glue directory once it is empty
/// (`device_del` → `cleanup_glue_dir`). Only `node` itself is removed: a
/// directory of that name that is not `node` stays.
pub(crate) fn battery_supply_dir_remove(handle: &str, node: &TcbArc<Kobject>) {
    let name = node.name();
    let holds = |dir: &TcbArc<Kobject>| {
        dir.get_child(name)
            .is_some_and(|child| TcbArc::ptr_eq(&child, node))
    };
    let class = class_register("power_supply");
    if holds(&class) {
        kobject_emit_uevent(node, UeventAction::Remove);
        class.remove_child(name);
        return;
    }
    let Some(adev) = acpi_device_kobj(handle) else {
        return;
    };
    let Some(glue) = adev.get_child("power_supply").filter(holds) else {
        return;
    };
    kobject_emit_uevent(node, UeventAction::Remove);
    class.remove_symlink(name);
    glue.remove_child(name);
    if glue.child_names().is_empty() && glue.symlink_names().is_empty() {
        adev.remove_child("power_supply");
    }
}

/// The `power_supply` device directory of the AC adapter of namespace
/// object `handle`, named `name`; `None` as for a battery.
pub(crate) fn ac_supply_dir(handle: &str, name: &str) -> Option<TcbArc<Kobject>> {
    match acpi_platform_device(handle, AC_DRIVER) {
        Some(pdev) => class_device_with_parent(&pdev, "power_supply", name),
        None => parentless_supply(name),
    }
}

/// `acpi_thermal_zone_sysfs_add` for the zone of namespace object `handle`
/// published at `tz`: `thermal_zone` in the ACPI device, `device` in the
/// zone. Nothing when the object has no ACPI device in sysfs.
pub(crate) fn thermal_zone_links(handle: &str, tz: &Kobject) {
    let _ = acpi_platform_device(handle, THERMAL_DRIVER);
    if let Some(adev) = acpi_device_kobj(handle) {
        sysfs_create_link(&adev, tz, "thermal_zone");
        sysfs_create_link(tz, &adev, "device");
    }
}

/// `acpi_pm_wakeup_event(&battery->device->dev)` for the battery of
/// namespace object `handle`. Nothing when the object has no ACPI device
/// in sysfs, which [`battery_supply_dir`] gave no wakeup source.
pub(crate) fn battery_wakeup_event(handle: &str) {
    if let Some(adev) = acpi_device_kobj(handle) {
        narf_bus::wakeup::acpi_pm_wakeup_event(adev.name());
    }
}

#[cfg(feature = "kernel-test")]
#[path = "acpi_supply_glue_tests.rs"]
mod tests;
