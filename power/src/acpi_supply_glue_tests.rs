// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI battery / AC / thermal device placement: drivers/acpi/battery.c
// (sysfs_add_battery), drivers/acpi/ac.c (acpi_ac_probe),
// drivers/acpi/thermal.c (acpi_thermal_zone_sysfs_add).
// Linux kernel credits: see LICENSES.md.

//! Supplies of a namespace object without an ACPI device stay parentless;
//! with one (any device the scan published that has no physical node yet
//! stands in), the battery sits under the ACPI device and the AC adapter
//! under its platform device, and a thermal zone links to and from its
//! ACPI device.

use alloc::format;
use alloc::string::String;

use narf_filesystem::sysfs::acpi_bus::{acpi_primary_physical_node, acpi_unbind_one};
use narf_filesystem::sysfs::{get_or_create_child, get_root};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// A device the ACPI scan published, present, with no physical node:
/// `(dev_name, handle)`.
fn free_acpi_device() -> Option<(String, String)> {
    narf_aml::acpi_scan::scanned()?.iter().find_map(|d| {
        let h = d.handle.clone()?;
        (acpi_device_kobj(&h).is_some()
            && narf_filesystem::sysfs::acpi_bus::acpi_device_modalias(&h).is_some()
            && acpi_primary_physical_node(&h).is_none())
        .then(|| (d.name.clone(), h))
    })
}

/// The directory at sysfs path `path` (`/sys/...`).
fn dir_at(path: &str) -> Option<Arc<Kobject>> {
    let mut k = get_root();
    for c in path
        .trim_start_matches("/sys")
        .split('/')
        .filter(|c| !c.is_empty())
    {
        k = k.get_child(c)?;
    }
    Some(k)
}

/// Undo `acpi_platform_device` for `pdev`, named `name`.
fn remove_platform_device(pdev: &Arc<Kobject>, name: &str) {
    acpi_unbind_one(pdev);
    let bus = get_or_create_child(&get_or_create_child(&get_root(), "bus"), "platform");
    get_or_create_child(&bus, "devices").remove_symlink(name);
    let path = pdev.path();
    if let Some(parent) = path.rsplit_once('/').and_then(|(p, _)| dir_at(p)) {
        parent.remove_child(name);
    }
}

fn smoke_power_acpi_supply_parents() -> TestResult {
    let class = class_register("power_supply");
    let lone = battery_supply_dir("\\_SB.NARF.NONE", "NARFTB0");
    let r = check(
        lone.path() == "/sys/class/power_supply/NARFTB0"
            && lone.get_symlink("subsystem").as_deref() == Some("../../../class/power_supply"),
        "supply without an ACPI device not parentless",
    );
    class.remove_child("NARFTB0");
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    let Some((name, handle)) = free_acpi_device() else {
        return TestResult::Pass;
    };
    let Some(adev) = acpi_device_kobj(&handle) else {
        return TestResult::Fail("scanned device has no directory");
    };
    let bat = battery_supply_dir(&handle, "NARFTB1");
    let pdev = acpi_primary_physical_node(&handle);
    let ac = ac_supply_dir(&handle, "NARFTA0");
    let r = (|| {
        check(
            bat.path() == format!("{}/power_supply/NARFTB1", adev.path()),
            "battery supply not under its ACPI device",
        )?;
        check(
            bat.get_symlink("device") == Some(format!("../../../{name}")),
            "battery device link",
        )?;
        check(
            class.get_symlink("NARFTB1").as_deref()
                == Some(&*format!(
                    "../../{}",
                    bat.path().trim_start_matches("/sys/")
                )),
            "/sys/class/power_supply link",
        )?;
        let pdev = pdev.as_ref().ok_or("no acpi-battery platform device")?;
        check(
            pdev.name() == name
                && pdev
                    .attr_show("uevent")
                    .is_some_and(|u| u.starts_with("DRIVER=acpi-battery\n")),
            "acpi-battery platform device",
        )?;
        check(
            ac.path() == format!("{}/power_supply/NARFTA0", pdev.path()),
            "AC supply not under its platform device",
        )?;
        Ok(())
    })();
    class.remove_symlink("NARFTB1");
    class.remove_symlink("NARFTA0");
    adev.remove_child("power_supply");
    if let Some(pdev) = &pdev {
        pdev.remove_child("power_supply");
        remove_platform_device(pdev, &name);
    }
    result(r)
}
kernel_test_in!("power/acpi_supply_glue", smoke_power_acpi_supply_parents);

/// `acpi_thermal_zone_sysfs_add`: `thermal_zone` in the ACPI device,
/// `device` in the zone; neither without an ACPI device.
fn smoke_power_acpi_thermal_zone_links() -> TestResult {
    let class = class_register("thermal");
    let tz = class_device_register(class.clone(), "narf_test_zone");
    thermal_zone_links("\\_SB.NARF.NONE", &tz);
    if tz.get_symlink("device").is_some() {
        class.remove_child("narf_test_zone");
        return TestResult::Fail("device link without an ACPI device");
    }
    let Some((name, handle)) = free_acpi_device() else {
        class.remove_child("narf_test_zone");
        return TestResult::Pass;
    };
    thermal_zone_links(&handle, &tz);
    let adev = acpi_device_kobj(&handle);
    let pdev = acpi_primary_physical_node(&handle);
    let r = (|| {
        let adev = adev.as_ref().ok_or("scanned device has no directory")?;
        let apath = adev.path();
        let depth = apath.split('/').filter(|c| !c.is_empty()).count() - 1;
        check(
            adev.get_symlink("thermal_zone")
                == Some(format!(
                    "{}class/thermal/narf_test_zone",
                    "../".repeat(depth)
                )),
            "thermal_zone link in the ACPI device",
        )?;
        check(
            tz.get_symlink("device")
                == Some(format!("../../../{}", apath.trim_start_matches("/sys/"))),
            "device link in the zone",
        )?;
        check(
            pdev.as_ref().is_some_and(|p| {
                p.attr_show("uevent")
                    .is_some_and(|u| u.starts_with("DRIVER=acpi-thermal\n"))
            }),
            "acpi-thermal platform device",
        )?;
        Ok(())
    })();
    if let Some(adev) = &adev {
        adev.remove_symlink("thermal_zone");
    }
    if let Some(pdev) = &pdev {
        remove_platform_device(pdev, &name);
    }
    class.remove_child("narf_test_zone");
    result(r)
}
kernel_test_in!(
    "power/acpi_supply_glue",
    smoke_power_acpi_thermal_zone_links
);
