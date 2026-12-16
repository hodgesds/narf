// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI companions: drivers/acpi/glue.c (acpi_bind_one),
// drivers/pci/pci-acpi.c (acpi_pci_find_companion),
// drivers/acpi/acpi_platform.c (acpi_create_platform_device).
// Linux kernel credits: see LICENSES.md.

//! The scan → sysfs view, and the `firmware_node` / `physical_node` links
//! the machine's PCI functions and host bridges got (checked against the
//! companion each one should have; a machine without ACPI checks nothing).

use alloc::string::String;
use alloc::vec::Vec;

use narf_aml::acpi_scan::{AcpiDevice, BusType, Evaluated};
use narf_filesystem::sysfs::acpi_bus::{acpi_device_kobj, acpi_unbind_one};
use narf_filesystem::sysfs::{get_or_create_child, get_root, populate_pci_devices};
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

fn device(name: &str, handle: &str) -> AcpiDevice {
    AcpiDevice {
        name: String::from(name),
        parent: Some(0),
        handle: Some(String::from(handle)),
        bus_type: BusType::Device,
        ids: Vec::new(),
        platform_id: false,
        backlight: false,
        adr: None,
        uid: None,
        cid: Evaluated::Absent,
        status: 0x0f,
        sta: Evaluated::Absent,
        description: Evaluated::Absent,
        sun: Evaluated::Absent,
        hrv: Evaluated::Absent,
        ejectable: false,
        power_manageable: false,
        has_power_resources: false,
        power_resources: Default::default(),
        wakeup_resources: None,
        pci_root: None,
        pxm: None,
    }
}

/// Recorded objects map to their files: absent → no file, failed → `-EIO`;
/// power resource lists only with `power.flags.power_resources`.
fn smoke_acpi_bus_sysfs_device_view() -> TestResult {
    result((|| {
        let mut dev = device("INTC1026:00", "\\_SB.SCU0");
        dev.ids = alloc::vec![String::from("INTC1026"), String::from("PRP0001")];
        dev.sta = Evaluated::Failed;
        dev.status = 0;
        dev.description = Evaluated::Value(String::from("SCU"));
        dev.power_resources[0] = alloc::vec![3];
        let view = sysfs_device(&dev);
        check(view.path.as_deref() == Some("\\_SB_.SCU0"), "full pathname")?;
        check(view.status == Some(None), "failed _STA")?;
        check(view.sun.is_none() && view.cid.is_none(), "absent object")?;
        check(view.description == Some(Some(String::from("SCU"))), "_STR")?;
        check(view.modalias.is_empty(), "modalias of an absent device")?;
        check(
            view.power_resources.is_none(),
            "power resources without power.flags.power_resources",
        )?;
        dev.status = 0x0f;
        dev.has_power_resources = true;
        let view = sysfs_device(&dev);
        check(
            view.modalias == "acpi:INTC1026:",
            "PRP0001 kept in modalias",
        )?;
        check(
            view.power_resources.as_ref().is_some_and(|p| p[0] == [3]),
            "power resource list",
        )?;
        check(
            host_bridge_name(0, 0) == "pci0000:00" && host_bridge_name(0x10, 0x80) == "pci0010:80",
            "host bridge name",
        )?;
        Ok(())
    })())
}
kernel_test_in!(
    "drivers/platform/acpi_bus_sysfs",
    smoke_acpi_bus_sysfs_device_view
);

/// Every PCI function whose companion resolves carries `firmware_node` to
/// it, the companion links back, and a root bus's host bridge is bound to
/// its PCI root.
fn smoke_acpi_bus_sysfs_pci_firmware_nodes() -> TestResult {
    let Some(devices) = acpi_scan::scanned() else {
        return TestResult::Pass;
    };
    populate_pci_devices();
    result((|| {
        let sys_devices = get_root().get_child("devices").ok_or("no /sys/devices")?;
        for bus_dev in narf_bus::snapshot() {
            let BusKind::Pcie { addr, .. } = bus_dev.kind else {
                continue;
            };
            let host_name = host_bridge_name(addr.segment, addr.bus);
            let Some(host) = sys_devices.get_child(&host_name) else {
                continue;
            };
            let bdf = format!(
                "{:04x}:{:02x}:{:02x}.{}",
                addr.segment, addr.bus, addr.device, addr.function
            );
            let Some(kobj) = host.get_child(&bdf) else {
                continue;
            };
            let root_bus = narf_bus::pci::upstream_bridge(&bus_dev).is_none();
            if root_bus {
                if let Some(root) = acpi_scan::pci_root(&devices, addr.segment, addr.bus) {
                    let acpi = devices[root]
                        .handle
                        .as_deref()
                        .and_then(acpi_device_kobj)
                        .ok_or("PCI root without a directory")?;
                    let link = host
                        .get_symlink("firmware_node")
                        .ok_or("host bridge unbound")?;
                    check(
                        link.ends_with(&devices[root].name),
                        "host bridge bound to another device",
                    )?;
                    check(
                        acpi.symlink_names()
                            .iter()
                            .any(|n| n.starts_with("physical_node")),
                        "PCI root without physical_node",
                    )?;
                }
            }
            let companion = pci_companion(&devices, &bus_dev);
            match (companion, kobj.get_symlink("firmware_node")) {
                (None, None) => {}
                (Some(i), Some(link)) => {
                    check(
                        link.ends_with(&devices[i].name),
                        "firmware_node names another device",
                    )?;
                    check(link.starts_with("../"), "firmware_node is not relative")?;
                    let acpi = devices[i]
                        .handle
                        .as_deref()
                        .and_then(acpi_device_kobj)
                        .ok_or("companion without a directory")?;
                    let back = acpi
                        .symlink_names()
                        .into_iter()
                        .filter(|n| n.starts_with("physical_node"))
                        .filter_map(|n| acpi.get_symlink(&n))
                        .any(|target| target.ends_with(&bdf));
                    check(back, "companion has no physical_node to the function")?;
                }
                (None, Some(_)) => return Err("firmware_node without a companion"),
                (Some(_), None) => return Err("companion not bound"),
            }
        }
        Ok(())
    })())
}
kernel_test_in!(
    "drivers/platform/acpi_bus_sysfs",
    smoke_acpi_bus_sysfs_pci_firmware_nodes
);

/// An ACPI platform device whose ACPI parent has no physical node lives
/// under `/sys/devices/platform`; a handle the scan does not know gets no
/// `firmware_node`.
fn smoke_acpi_bus_sysfs_platform_device_node() -> TestResult {
    let name = "NARFT001:00";
    let node = crate::intel_scu_ipc::acpi_platform_device_node(
        "\\_SB.NRFT",
        name,
        "narf-test",
        "acpi:NARFT001:",
    );
    let r = (|| {
        check(
            node.path() == "/sys/devices/platform/NARFT001:00",
            "platform device not under /sys/devices/platform",
        )?;
        check(
            node.get_symlink("subsystem").as_deref() == Some("../../../bus/platform"),
            "subsystem link",
        )?;
        check(
            node.get_symlink("firmware_node").is_none(),
            "firmware_node without a companion",
        )?;
        check(
            node.attr_show("uevent").as_deref()
                == Some("DRIVER=narf-test\nMODALIAS=acpi:NARFT001:\n"),
            "uevent",
        )?;
        let bus_devices = get_or_create_child(
            &get_or_create_child(&get_or_create_child(&get_root(), "bus"), "platform"),
            "devices",
        );
        check(
            bus_devices.get_symlink(name).as_deref()
                == Some("../../../devices/platform/NARFT001:00"),
            "/sys/bus/platform/devices link",
        )?;
        bus_devices.remove_symlink(name);
        Ok(())
    })();
    acpi_unbind_one(&node);
    let platform = get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
    platform.remove_child(name);
    result(r)
}
kernel_test_in!(
    "drivers/platform/acpi_bus_sysfs",
    smoke_acpi_bus_sysfs_platform_device_node
);
