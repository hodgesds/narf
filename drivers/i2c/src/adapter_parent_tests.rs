// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux I2C adapter placement: drivers/i2c/i2c-core-base.c
// (i2c_register_adapter), drivers/i2c/i2c-dev.c (i2cdev_attach_adapter),
// drivers/i2c/busses/i2c-designware-common.c (i2c_dw_probe),
// drivers/acpi/glue.c (acpi_device_notify, acpi_bind_one),
// fs/kernfs/symlink.c (kernfs_get_target_path), include/linux/acpi.h
// (acpi_preset_companion), drivers/acpi/glue.c (acpi_find_child_device).
// Linux kernel credits: see LICENSES.md.

//! An adapter with a parent sits below it and every link follows it; an
//! adapter with an ACPI companion is bound to it; a DesignWare
//! controller's parent is its platform device; an SMBus adapter's
//! companion comes from its PCI function's. Devices the ACPI scan
//! published with no physical node stand in for the controllers.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use async_trait::async_trait;
use narf_filesystem::sysfs::acpi_bus::{
    acpi_bind_one, acpi_device_kobj, acpi_device_modalias, acpi_unbind_one,
};
use narf_filesystem::sysfs::{get_or_create_child, Kobject};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::{I2cBus, I2cError, I2cOp};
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

/// An adapter with a chosen parent and companion.
#[derive(Debug)]
struct PlacedBus {
    name: String,
    parent: Option<String>,
    companion: Option<String>,
}

#[async_trait]
impl I2cBus for PlacedBus {
    async fn transfer(&self, _addr: u8, _ops: &mut [I2cOp<'_>]) -> Result<(), I2cError> {
        Err(I2cError::Nack)
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn sysfs_parent(&self) -> Option<String> {
        self.parent.clone()
    }

    fn acpi_companion(&self) -> Option<String> {
        self.companion.clone()
    }
}

fn bus(name: &str, parent: Option<&str>, companion: Option<&str>) -> Arc<dyn I2cBus> {
    Arc::new(PlacedBus {
        name: String::from(name),
        parent: parent.map(String::from),
        companion: companion.map(String::from),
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

/// Devices the ACPI scan published, present, with no physical node:
/// `(dev_name, handle)`.
fn free_acpi_devices() -> Vec<(String, String)> {
    let Some(devices) = narf_aml::acpi_scan::scanned() else {
        return Vec::new();
    };
    devices
        .iter()
        .filter_map(|d| {
            let h = d.handle.clone()?;
            (acpi_device_kobj(&h).is_some()
                && acpi_device_modalias(&h).is_some()
                && acpi_primary_physical_node(&h).is_none())
            .then(|| (d.name.clone(), h))
        })
        .collect()
}

/// Undo `acpi_platform_device` for `pdev`.
fn remove_platform_device(pdev: &TcbArc<Kobject>) {
    let name = String::from(pdev.name());
    acpi_unbind_one(pdev);
    let bus = get_or_create_child(&get_or_create_child(&get_root(), "bus"), "platform");
    get_or_create_child(&bus, "devices").remove_symlink(&name);
    let path = pdev.path();
    if let Some(parent) = path.rsplit_once('/').and_then(|(p, _)| dir_at(p)) {
        parent.remove_child(&name);
    }
}

/// `i2c_register_adapter` with `adap->dev.parent` set: `i2c-<N>` below
/// the parent; the bus, class and devnum links and the class device's
/// `device` link reach it (relative as `kernfs_get_target_path` makes
/// them); clients sit below it; all of it goes with the adapter.
fn smoke_i2c_adapter_under_parent() -> TestResult {
    crate::registry::__reset_for_test();
    crate::client::__reset_for_test();
    let platform = get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
    let _pdev = get_or_create_child(&platform, "NRFT0010:00");
    let r = (|| {
        let adapter =
            crate::registry::add_adapter(bus("narf-placed", Some("platform/NRFT0010:00"), None))
                .ok_or("adapter refused")?;
        let nr = adapter.nr();
        let name = format!("i2c-{nr}");
        let path = format!("/sys/devices/platform/NRFT0010:00/{name}");
        check(
            crate::i2c_dev::adapter_sysfs_path(&adapter).as_deref() == Some(path.as_str()),
            "adapter not below its parent",
        )?;
        check(
            dir_at(&format!("/sys/devices/{name}")).is_none(),
            "adapter also at /sys/devices",
        )?;
        let dir = dir_at(&path).ok_or("adapter directory")?;
        check(
            dir.get_symlink("subsystem").as_deref() == Some("../../../../bus/i2c"),
            "subsystem link",
        )?;
        check(
            dir_at("/sys/bus/i2c/devices")
                .and_then(|d| d.get_symlink(&name))
                .as_deref()
                == Some(format!("../../../devices/platform/NRFT0010:00/{name}").as_str()),
            "bus link",
        )?;
        let cdev = format!("devices/platform/NRFT0010:00/{name}/i2c-dev/{name}");
        check(
            dir_at("/sys/class/i2c-dev")
                .and_then(|d| d.get_symlink(&name))
                .as_deref()
                == Some(format!("../../{cdev}").as_str()),
            "class link",
        )?;
        check(
            dir_at("/sys/dev/char")
                .and_then(|d| d.get_symlink(&format!("89:{nr}")))
                .as_deref()
                == Some(format!("../../{cdev}").as_str()),
            "devnum link",
        )?;
        check(
            dir_at(&format!("/sys/{cdev}"))
                .and_then(|c| c.get_symlink("device"))
                .as_deref()
                == Some(format!("../../../{name}").as_str()),
            "class device link",
        )?;
        let client = crate::client::new_client_device(adapter.bus(), 0x50, "narf-placed")
            .map_err(|_| "client refused")?;
        check(
            crate::i2c_dev::client_sysfs_path(&client).as_deref()
                == Some(format!("{path}/{nr}-0050").as_str()),
            "client not below the adapter",
        )?;
        crate::registry::del_adapter(&adapter);
        check(
            dir_at(&path).is_none()
                && dir_at("/sys/bus/i2c/devices").is_some_and(|d| d.get_symlink(&name).is_none())
                && dir_at("/sys/class/i2c-dev").is_some_and(|d| d.get_symlink(&name).is_none()),
            "removal left the adapter",
        )?;
        Ok(())
    })();
    crate::registry::__reset_for_test();
    crate::client::__reset_for_test();
    platform.remove_child("NRFT0010:00");
    result(r)
}
kernel_test_in!("drivers-i2c/adapter_parent", smoke_i2c_adapter_under_parent);

/// `device_add` → `acpi_device_notify`: an adapter with a companion gets
/// `firmware_node` and is the companion's `physical_node` until it is
/// removed.
fn smoke_i2c_adapter_binds_companion() -> TestResult {
    let Some((_, handle)) = free_acpi_devices().into_iter().next() else {
        return TestResult::Pass;
    };
    let Some(adev) = acpi_device_kobj(&handle) else {
        return TestResult::Fail("scanned device has no directory");
    };
    crate::registry::__reset_for_test();
    crate::client::__reset_for_test();
    let r = (|| {
        let adapter = crate::registry::add_adapter(bus("narf-companion", None, Some(&handle)))
            .ok_or("adapter refused")?;
        let nr = adapter.nr();
        let dir = dir_at(&format!("/sys/devices/i2c-{nr}")).ok_or("adapter directory")?;
        let apath = adev.path();
        let depth = apath.split('/').filter(|c| !c.is_empty()).count() - 2;
        check(
            dir.get_symlink("firmware_node")
                == Some(format!("../{}", apath.trim_start_matches("/sys/devices/"))),
            "firmware_node of the adapter",
        )?;
        check(
            adev.get_symlink("physical_node") == Some(format!("{}i2c-{nr}", "../".repeat(depth))),
            "physical_node of the companion",
        )?;
        check(
            acpi_primary_physical_node(&handle).is_some_and(|p| TcbArc::ptr_eq(&p, &dir)),
            "adapter is not the primary physical node",
        )?;
        crate::registry::del_adapter(&adapter);
        check(
            adev.get_symlink("physical_node").is_none()
                && acpi_primary_physical_node(&handle).is_none(),
            "removal left the binding",
        )?;
        Ok(())
    })();
    crate::registry::__reset_for_test();
    crate::client::__reset_for_test();
    result(r)
}
kernel_test_in!(
    "drivers-i2c/adapter_parent",
    smoke_i2c_adapter_binds_companion
);

/// The DesignWare parent: the controller's ACPI platform device, bound to
/// the Linux driver of its id, the same device on a second probe; an
/// existing physical node instead; nothing for an id no DesignWare driver
/// claims or a node without an ACPI device.
fn smoke_i2c_designware_parent() -> TestResult {
    let r = check(
        designware_driver("AMDI0010") == Some("i2c_designware")
            && designware_driver("INT33C3") == Some("i2c_designware")
            && designware_driver("INT34B7") == Some("intel-lpss")
            && designware_driver("INT34C5").is_none()
            && designware_parent("AMDI0010", "\\_SB.NARF.NONE").is_none(),
        "driver table / missing ACPI device",
    );
    if r.is_err() {
        return result(r);
    }
    let free = free_acpi_devices();
    let (Some((name, handle)), Some((_, other))) = (free.first(), free.get(1)) else {
        return TestResult::Pass;
    };
    let devices = get_or_create_child(&get_root(), "devices");
    let fake = get_or_create_child(&devices, "narf-dw-pci");
    let r = (|| {
        check(
            designware_parent("INT34C5", handle).is_none()
                && acpi_primary_physical_node(handle).is_none(),
            "an unclaimed id made a platform device",
        )?;
        let parent = designware_parent("AMDI0010", handle).ok_or("no platform device")?;
        let pdev = acpi_primary_physical_node(handle).ok_or("platform device not bound")?;
        check(
            devices_relative(&pdev).as_deref() == Some(parent.as_str())
                && pdev.name() == name.as_str()
                && pdev
                    .attr_show("uevent")
                    .is_some_and(|u| u.starts_with("DRIVER=i2c_designware\n")),
            "parent is not the controller's platform device",
        )?;
        check(
            designware_parent("AMDI0010", handle).as_deref() == Some(parent.as_str()),
            "a second probe moved the parent",
        )?;
        check(acpi_bind_one(&fake, other).is_ok(), "bind stand-in")?;
        check(
            designware_parent("AMDI0010", other).as_deref() == Some("narf-dw-pci"),
            "existing physical node not used",
        )?;
        Ok(())
    })();
    if let Some(pdev) = acpi_primary_physical_node(handle) {
        remove_platform_device(&pdev);
    }
    acpi_unbind_one(&fake);
    devices.remove_child("narf-dw-pci");
    result(r)
}
kernel_test_in!("drivers-i2c/adapter_parent", smoke_i2c_designware_parent);

/// `ACPI_COMPANION(&pci_dev->dev)`: the object a PCI function was bound to
/// (its `firmware_node`), none without one; a stand-in bound and unbound.
fn smoke_i2c_pci_function_companion() -> TestResult {
    let r = (|| {
        check(
            pci_function_companion("pci0000:00/narf-none").is_none(),
            "an unpublished function has a companion",
        )?;
        for device in narf_bus::snapshot() {
            let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
                continue;
            };
            let path = crate::i801::pci_names(addr).1;
            let Some(node) = devices_node(&path) else {
                continue;
            };
            let link = node.get_symlink("firmware_node");
            let ok = match pci_function_companion(&path) {
                Some(h) => acpi_device_kobj(&h).is_some_and(|adev| {
                    link.as_deref().is_some_and(|l| {
                        l.ends_with(adev.path().trim_start_matches("/sys/devices/"))
                    })
                }),
                None => link.is_none(),
            };
            check(ok, "companion differs from the function's firmware_node")?;
        }
        Ok(())
    })();
    if r.is_err() {
        return result(r);
    }
    let Some((_, handle)) = free_acpi_devices().into_iter().next() else {
        return TestResult::Pass;
    };
    let devices = get_or_create_child(&get_root(), "devices");
    let fake = get_or_create_child(&devices, "narf-smbus-fn");
    let r = (|| {
        check(
            pci_function_companion("narf-smbus-fn").is_none(),
            "unbound stand-in has a companion",
        )?;
        check(acpi_bind_one(&fake, &handle).is_ok(), "bind stand-in")?;
        check(
            pci_function_companion("narf-smbus-fn").as_deref() == Some(handle.as_str()),
            "companion of the bound stand-in",
        )?;
        acpi_unbind_one(&fake);
        check(
            pci_function_companion("narf-smbus-fn").is_none(),
            "companion after unbind",
        )?;
        Ok(())
    })();
    acpi_unbind_one(&fake);
    devices.remove_child("narf-smbus-fn");
    result(r)
}
kernel_test_in!(
    "drivers-i2c/adapter_parent",
    smoke_i2c_pci_function_companion
);

/// `acpi_preset_companion`: the child with the port's `_ADR` (the only
/// one with it), none under a missing parent or for an unused `_ADR`.
fn smoke_i2c_preset_companion() -> TestResult {
    let r = check(
        preset_companion("\\_SB.NARF.NONE", 0).is_none(),
        "a missing parent has a child",
    );
    if r.is_err() {
        return result(r);
    }
    let Some(devices) = narf_aml::acpi_scan::scanned() else {
        return TestResult::Pass;
    };
    let unique = devices.iter().find_map(|d| {
        let (parent, adr) = (d.parent?, d.adr?);
        let alone = devices
            .iter()
            .filter(|o| o.parent == Some(parent) && o.adr == Some(adr))
            .count()
            == 1;
        let ph = devices[parent].handle.clone()?;
        alone.then(|| (ph, adr, d.handle.clone()))
    });
    let Some((parent, adr, handle)) = unique else {
        return TestResult::Pass;
    };
    result(
        check(
            preset_companion(&parent, adr) == handle,
            "child with the port's _ADR",
        )
        .and_then(|()| {
            check(
                devices.iter().any(|o| o.adr == Some(u64::MAX))
                    || preset_companion(&parent, u64::MAX).is_none(),
                "child for an unused _ADR",
            )
        }),
    )
}
kernel_test_in!("drivers-i2c/adapter_parent", smoke_i2c_preset_companion);
