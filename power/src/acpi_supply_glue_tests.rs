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
use narf_lib::tcb_arena::TcbArc;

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
fn dir_at(path: &str) -> Option<TcbArc<Kobject>> {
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
fn remove_platform_device(pdev: &TcbArc<Kobject>, name: &str) {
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
        lone.as_ref().is_some_and(|lone| {
            lone.path() == "/sys/class/power_supply/NARFTB0"
                && lone.get_symlink("subsystem").as_deref() == Some("../../../class/power_supply")
        }),
        "supply without an ACPI device not parentless",
    )
    .and_then(|()| {
        check(
            ac_supply_dir("\\_SB.NARF.NON2", "NARFTB0").is_none(),
            "a second supply of the same name",
        )
    });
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
        let bat = bat.as_ref().ok_or("battery supply refused")?;
        let ac = ac.as_ref().ok_or("AC supply refused")?;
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
    let _ = narf_bus::wakeup::acpi_device_init_wakeup(&name, false);
    adev.remove_child("power_supply");
    if let Some(pdev) = &pdev {
        pdev.remove_child("power_supply");
        remove_platform_device(pdev, &name);
    }
    result(r)
}
kernel_test_in!("power/acpi_supply_glue", smoke_power_acpi_supply_parents);

/// The battery's ACPI device gets a wakeup source with the battery's
/// supply (`acpi_battery_add`: `device_init_wakeup(&device->dev, 1)`),
/// named after the device and linked to it from `/sys/class/wakeup`, and
/// a battery wakeup (`acpi_pm_wakeup_event`) is one event of that source
/// (#2734). Disabling it takes the source away again.
fn smoke_power_acpi_battery_wakeup_source() -> TestResult {
    use narf_bus::wakeup;
    let Some((name, handle)) = free_acpi_device() else {
        return TestResult::Pass;
    };
    if wakeup::acpi_wakeup_device(&name).is_some() {
        // Some other driver made it a wakeup source; leave it alone.
        return TestResult::Pass;
    }
    let Some(adev) = acpi_device_kobj(&handle) else {
        return TestResult::Fail("scanned device has no directory");
    };
    let class = class_register("power_supply");
    // No source, no event: nothing to count and nothing to panic on.
    battery_wakeup_event(&handle);
    let bat = battery_supply_dir(&handle, "NARFTB2");
    let pdev = acpi_primary_physical_node(&handle);
    let r = (|| {
        bat.as_ref().ok_or("battery supply refused")?;
        let device =
            wakeup::acpi_wakeup_device(&name).ok_or("battery ACPI device has no wakeup source")?;
        let (id, ws_name) = wakeup::wakeup_source(device).ok_or("no source attached")?;
        check(ws_name == name, "source not named after the ACPI device")?;
        if let Some(node) = dir_at(&format!("/sys/class/wakeup/wakeup{id}")) {
            check(
                node.get_symlink("device") == Some(format!("../../../bus/acpi/devices/{name}")),
                "wakeup class device link",
            )?;
        }
        check(
            wakeup::acpi_device_init_wakeup(&name, true) == Some(device)
                && wakeup::wakeup_source(device).map(|(i, _)| i) == Some(id),
            "a second init replaced the source",
        )?;
        let before = wakeup::wakeup_stats(device).map_or(0, |s| s.event_count);
        battery_wakeup_event(&handle);
        check(
            wakeup::wakeup_stats(device).is_some_and(|s| s.event_count == before + 1 && !s.active),
            "battery wakeup is not one event of the source",
        )?;
        check(
            wakeup::acpi_device_init_wakeup(&name, false).is_none()
                && wakeup::acpi_wakeup_device(&name).is_none()
                && wakeup::wakeup_source(device).is_none(),
            "disabling kept the source",
        )?;
        Ok(())
    })();
    let _ = wakeup::acpi_device_init_wakeup(&name, false);
    class.remove_symlink("NARFTB2");
    adev.remove_child("power_supply");
    if let Some(pdev) = &pdev {
        remove_platform_device(pdev, &name);
    }
    result(r)
}
kernel_test_in!(
    "power/acpi_supply_glue",
    smoke_power_acpi_battery_wakeup_source
);

/// Undo `class_device_virtual("thermal", name)`.
fn remove_virtual_thermal(name: &str) {
    class_register("thermal").remove_symlink(name);
    if let Some(glue) = dir_at("/sys/devices/virtual/thermal") {
        glue.remove_child(name);
    }
}

/// An ACPI zone and a cooling device are parentless thermal class
/// devices (`/sys/devices/virtual/thermal/…`, linked from
/// `/sys/class/thermal`); the zone's `type` is `acpitz`. With an ACPI
/// device, `acpi_thermal_zone_sysfs_add` links `thermal_zone` in it and
/// `device` in the zone.
fn smoke_power_acpi_thermal_zone_links() -> TestResult {
    let class = class_register("thermal");
    crate::sysfs_bridge::register_thermal_zone_sysfs(
        crate::acpi_thermal::ThermalZone {
            path: String::from("\\_TZ.NRFT"),
        },
        97,
    );
    let _ = crate::sysfs_bridge::register_cooling_device_sysfs(
        crate::sysfs_bridge::CoolingDeviceNode::new("Fan", 7),
        97,
    );
    let r = (|| {
        let tz = dir_at("/sys/devices/virtual/thermal/thermal_zone97")
            .ok_or("zone not under /sys/devices/virtual/thermal")?;
        check(
            tz.attr_show("type").as_deref() == Some("acpitz\n"),
            "ACPI zone type is not acpitz",
        )?;
        check(
            class.get_symlink("thermal_zone97").as_deref()
                == Some("../../devices/virtual/thermal/thermal_zone97")
                && tz.get_symlink("subsystem").as_deref() == Some("../../../../class/thermal"),
            "zone class / subsystem links",
        )?;
        check(
            tz.get_symlink("device").is_none(),
            "device link without an ACPI device",
        )?;
        check(
            dir_at("/sys/devices/virtual/thermal/cooling_device97")
                .is_some_and(|c| c.attr_show("max_state").as_deref() == Some("7\n"))
                && class.get_symlink("cooling_device97").as_deref()
                    == Some("../../devices/virtual/thermal/cooling_device97"),
            "cooling device not under /sys/devices/virtual/thermal",
        )?;
        Ok(())
    })();
    remove_virtual_thermal("thermal_zone97");
    remove_virtual_thermal("cooling_device97");
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    let Some((name, handle)) = free_acpi_device() else {
        return TestResult::Pass;
    };
    let Some(tz) =
        narf_filesystem::sysfs::class_glue::class_device_virtual("thermal", "narf_test_zone")
    else {
        return TestResult::Fail("zone refused");
    };
    thermal_zone_links(&handle, &tz);
    let adev = acpi_device_kobj(&handle);
    let pdev = acpi_primary_physical_node(&handle);
    let r = (|| {
        let adev = adev.as_ref().ok_or("scanned device has no directory")?;
        let apath = adev.path();
        let depth = apath.split('/').filter(|c| !c.is_empty()).count() - 2;
        check(
            adev.get_symlink("thermal_zone")
                == Some(format!(
                    "{}virtual/thermal/narf_test_zone",
                    "../".repeat(depth)
                )),
            "thermal_zone link in the ACPI device",
        )?;
        check(
            tz.get_symlink("device")
                == Some(format!(
                    "../../../{}",
                    apath.trim_start_matches("/sys/devices/")
                )),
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
    remove_virtual_thermal("narf_test_zone");
    result(r)
}
kernel_test_in!(
    "power/acpi_supply_glue",
    smoke_power_acpi_thermal_zone_links
);
