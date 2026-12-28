// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI device objects in sysfs: drivers/acpi/device_sysfs.c,
// drivers/acpi/power.c (acpi_power_expose_list), drivers/acpi/glue.c
// (acpi_bind_one, acpi_unbind_one).
// Linux kernel credits: see LICENSES.md.

//! The ACPI device projection on a private sysfs root: the hierarchy,
//! every `device_sysfs.c` format and visibility rule, the power resource
//! groups, and `firmware_node` / `physical_node[N]` binding.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use narf_lib::tcb_arena::TcbArc;

fn s(v: &str) -> String {
    String::from(v)
}

fn fixture() -> Vec<AcpiSysfsDevice> {
    let root = AcpiSysfsDevice {
        name: s("LNXSYSTM:00"),
        handle: Some(s("\\")),
        path: Some(s("\\")),
        ids: alloc::vec![s("LNXSYSTM")],
        modalias: s("acpi:LNXSYSTM:"),
        ..Default::default()
    };
    let sybus = AcpiSysfsDevice {
        name: s("LNXSYBUS:00"),
        parent: Some(0),
        handle: Some(s("\\_SB")),
        path: Some(s("\\_SB_")),
        ids: alloc::vec![s("LNXSYBUS")],
        modalias: s("acpi:LNXSYBUS:"),
        ..Default::default()
    };
    let pci0 = AcpiSysfsDevice {
        name: s("PNP0A08:00"),
        parent: Some(1),
        handle: Some(s("\\_SB.PCI0")),
        path: Some(s("\\_SB_.PCI0")),
        ids: alloc::vec![s("PNP0A08"), s("PNP0A03")],
        modalias: s("acpi:PNP0A08:PNP0A03:"),
        uid: Some(s("0")),
        cid: Some(Some(alloc::vec![s("PNP0A03")])),
        status: Some(Some(15)),
        ..Default::default()
    };
    let bridge = AcpiSysfsDevice {
        name: s("device:00"),
        parent: Some(2),
        handle: Some(s("\\_SB.PCI0.TST7")),
        path: Some(s("\\_SB_.PCI0.TST7")),
        adr: Some(0x0008_0001),
        power_manageable: true,
        power_resources: Some([alloc::vec![4], Vec::new(), Vec::new(), alloc::vec![4]]),
        wakeup_resources: Some(alloc::vec![4]),
        ..Default::default()
    };
    let power = AcpiSysfsDevice {
        name: s("LNXPOWER:00"),
        parent: Some(2),
        handle: Some(s("\\_SB.PCI0.P0ST")),
        path: Some(s("\\_SB_.PCI0.P0ST")),
        ids: alloc::vec![s("LNXPOWER")],
        modalias: s("acpi:LNXPOWER:"),
        status: Some(Some(1)),
        ..Default::default()
    };
    let scu = AcpiSysfsDevice {
        name: s("INTC1026:00"),
        parent: Some(1),
        handle: Some(s("\\_SB.SCU0")),
        path: Some(s("\\_SB_.SCU0")),
        ids: alloc::vec![s("INTC1026")],
        // Not present: no modalias.
        modalias: String::new(),
        adr: Some(0x1_0000_0000),
        cid: Some(None),
        status: Some(None),
        description: Some(Some(s("SCU"))),
        sun: Some(Some(7)),
        hrv: Some(None),
        ejectable: true,
        ..Default::default()
    };
    let button = AcpiSysfsDevice {
        name: s("LNXPWRBN:00"),
        parent: Some(0),
        ids: alloc::vec![s("LNXPWRBN")],
        modalias: s("acpi:LNXPWRBN:"),
        ..Default::default()
    };
    alloc::vec![root, sybus, pci0, bridge, power, scu, button]
}

fn walk(root: &TcbArc<Kobject>, path: &[&str]) -> Result<TcbArc<Kobject>, &'static str> {
    path.iter()
        .try_fold(root.clone(), |node, part| node.get_child(part))
        .ok_or("expected sysfs directory missing")
}

fn check(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn result(r: Result<(), &'static str>) -> TestResult {
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

const PCI0: [&str; 4] = ["devices", "LNXSYSTM:00", "LNXSYBUS:00", "PNP0A08:00"];

/// The hierarchy, the bus links and every attribute format.
fn smoke_sysfs_acpi_device_attrs() -> TestResult {
    let slot: Slot = IrqSafeSpinLock::new(None);
    let root = Kobject::new_root("acpi-attrs-test");
    publish_in(&slot, root.clone(), fixture());
    result((|| {
        let pci0 = walk(&root, &PCI0)?;
        let show = |k: &Kobject, n: &str| k.attr_show(n);
        check(show(&pci0, "hid").as_deref() == Some("PNP0A08\n"), "hid")?;
        check(
            show(&pci0, "modalias").as_deref() == Some("acpi:PNP0A08:PNP0A03:\n"),
            "modalias",
        )?;
        check(
            show(&pci0, "path").as_deref() == Some("\\_SB_.PCI0\n"),
            "path",
        )?;
        check(show(&pci0, "uid").as_deref() == Some("0\n"), "uid")?;
        check(show(&pci0, "cid").as_deref() == Some("PNP0A03\n"), "cid")?;
        check(show(&pci0, "status").as_deref() == Some("15\n"), "status")?;
        check(
            show(&pci0, "uevent").as_deref() == Some("MODALIAS=acpi:PNP0A08:PNP0A03:\n"),
            "uevent",
        )?;
        check(
            !pci0.has_attr("adr")
                && !pci0.has_attr("description")
                && !pci0.has_attr("sun")
                && !pci0.has_attr("eject")
                && !pci0.has_attr("power_state")
                && !pci0.has_attr("real_power_state")
                && pci0.get_child("power").is_none(),
            "attribute shown without its object",
        )?;
        check(
            pci0.get_symlink("subsystem").as_deref() == Some("../../../../bus/acpi"),
            "subsystem link",
        )?;
        let bus_devices = walk(&root, &["bus", "acpi", "devices"])?;
        check(
            bus_devices.get_symlink("PNP0A08:00").as_deref()
                == Some("../../../devices/LNXSYSTM:00/LNXSYBUS:00/PNP0A08:00"),
            "/sys/bus/acpi/devices link",
        )?;
        check(
            walk(&root, &["bus", "acpi", "drivers"]).is_ok(),
            "no drivers directory",
        )?;

        let bridge = walk(&pci0, &["device:00"])?;
        check(
            !bridge.has_attr("hid") && !bridge.has_attr("modalias"),
            "hid / modalias without IDs",
        )?;
        check(
            show(&bridge, "uevent").as_deref() == Some(""),
            "uevent without IDs",
        )?;
        check(
            show(&bridge, "adr").as_deref() == Some("0x00080001\n"),
            "adr",
        )?;
        check(
            show(&bridge, "power_state").as_deref() == Some("(unknown)\n"),
            "power_state of an uninitialised device",
        )?;
        for group in [
            "power_resources_D0",
            "power_resources_D3hot",
            "power_resources_wakeup",
        ] {
            check(
                walk(&bridge, &[group])?
                    .get_symlink("LNXPOWER:00")
                    .as_deref()
                    == Some("../../LNXPOWER:00"),
                "power resource group link",
            )?;
        }
        check(
            bridge.get_child("power_resources_D1").is_none(),
            "empty power resource group",
        )?;

        let scu = walk(
            &root,
            &["devices", "LNXSYSTM:00", "LNXSYBUS:00", "INTC1026:00"],
        )?;
        check(
            show(&scu, "modalias").as_deref() == Some(""),
            "absent device modalias",
        )?;
        check(
            show(&scu, "uevent").as_deref() == Some("MODALIAS=\n"),
            "absent device uevent",
        )?;
        check(
            show(&scu, "adr").as_deref() == Some("0x0000000100000000\n"),
            "64-bit adr",
        )?;
        check(show(&scu, "cid").as_deref() == Some(""), "failed _CID")?;
        check(
            show(&scu, "description").as_deref() == Some("SCU\n"),
            "description",
        )?;
        check(show(&scu, "sun").as_deref() == Some("7\n"), "sun")?;
        check(
            scu.attr_show_result("status") == Err(eio())
                && scu.attr_show_result("hrv") == Err(eio()),
            "failed object is not -EIO",
        )?;
        check(scu.attr_mode("eject") == Some(0o200), "eject mode")?;
        check(
            scu.attr_store("eject", b"0") == Some(Err(FsError::InvalidData))
                && scu.attr_store("eject", b"") == Some(Err(FsError::InvalidData)),
            "eject accepted a value other than 1",
        )?;
        check(
            scu.attr_store("eject", b"1\n") == Some(Err(FsError::NoDevice)),
            "eject without hotplug is not -ENODEV",
        )?;

        let button = walk(&root, &["devices", "LNXSYSTM:00", "LNXPWRBN:00"])?;
        check(!button.has_attr("path"), "fixed button has a path")?;
        check(
            show(&button, "hid").as_deref() == Some("LNXPWRBN\n"),
            "button hid",
        )?;
        check(
            acpi_power_state_string(3) == "D3hot" && acpi_power_state_string(9) == "(unknown)",
            "acpi_power_state_string",
        )?;
        // A second populate changes nothing.
        populate_in(&slot);
        check(
            walk(&root, &PCI0)?.attr_show("hid").as_deref() == Some("PNP0A08\n"),
            "repopulate",
        )?;
        Ok(())
    })())
}
kernel_test_in!("filesystem/sysfs_acpi", smoke_sysfs_acpi_device_attrs);

/// `acpi_bind_one` / `acpi_unbind_one`: link names, id reuse, `-EEXIST`,
/// the primary physical node and `ACPI_COMPANION`.
fn smoke_sysfs_acpi_bind_physical_nodes() -> TestResult {
    let slot: Slot = IrqSafeSpinLock::new(None);
    let root = Kobject::new_root("acpi-bind-test");
    publish_in(&slot, root.clone(), fixture());
    result((|| {
        let devices = get_or_create_child(&root, "devices");
        let host = get_or_create_child(&devices, "pci0000:00");
        let other = get_or_create_child(&devices, "platform");
        let pdev = get_or_create_child(&other, "PNP0A08:00");
        let pci0 = walk(&root, &PCI0)?;
        check(bind_in(&slot, &host, "\\_SB.PCI0").is_ok(), "bind host")?;
        check(
            host.get_symlink("firmware_node").as_deref()
                == Some("../LNXSYSTM:00/LNXSYBUS:00/PNP0A08:00"),
            "firmware_node link",
        )?;
        check(
            pci0.get_symlink("physical_node").as_deref() == Some("../../../pci0000:00"),
            "physical_node link",
        )?;
        check(
            bind_in(&slot, &host, "\\_SB.PCI0").is_ok(),
            "rebind is not a no-op",
        )?;
        check(
            bind_in(&slot, &host, "\\_SB.SCU0") == Err(FsError::AlreadyExists),
            "second companion accepted",
        )?;
        check(
            bind_in(&slot, &pdev, "\\_SB.MISS") == Err(FsError::NoDevice),
            "bound to a missing object",
        )?;
        check(
            bind_in(&slot, &pdev, "\\_SB.PCI0").is_ok(),
            "bind second node",
        )?;
        check(
            pci0.get_symlink("physical_node1").as_deref() == Some("../../../platform/PNP0A08:00"),
            "physical_node1 link",
        )?;
        check(
            primary_in(&slot, "\\_SB.PCI0").is_some_and(|p| Arc::ptr_eq(&p, &host)),
            "primary physical node",
        )?;
        check(
            companion_in(&slot, &pdev).as_deref() == Some("\\_SB.PCI0")
                && companion_in(&slot, &other).is_none(),
            "ACPI_COMPANION of a bound / unbound device",
        )?;
        unbind_in(&slot, &host);
        check(
            host.get_symlink("firmware_node").is_none()
                && pci0.get_symlink("physical_node").is_none()
                && companion_in(&slot, &host).is_none(),
            "unbind left a link",
        )?;
        check(
            primary_in(&slot, "\\_SB.PCI0").is_some_and(|p| Arc::ptr_eq(&p, &pdev)),
            "primary after unbind",
        )?;
        // The freed id 0 is reused.
        check(bind_in(&slot, &host, "\\_SB.PCI0").is_ok(), "rebind host")?;
        check(
            pci0.get_symlink("physical_node").as_deref() == Some("../../../pci0000:00"),
            "physical_node id not reused",
        )?;
        check(
            primary_in(&slot, "\\_SB.PCI0").is_some_and(|p| Arc::ptr_eq(&p, &host)),
            "list not kept sorted by id",
        )?;
        check(primary_in(&slot, "\\_SB.SCU0").is_none(), "unbound primary")?;
        Ok(())
    })())
}
kernel_test_in!(
    "filesystem/sysfs_acpi",
    smoke_sysfs_acpi_bind_physical_nodes
);

/// `acpi_device_modalias` of a companion: the recorded string; none for a
/// device that is not present or an object the scan does not know.
fn smoke_sysfs_acpi_companion_modalias() -> TestResult {
    let slot: Slot = IrqSafeSpinLock::new(None);
    publish_in(&slot, Kobject::new_root("acpi-modalias-test"), fixture());
    result((|| {
        check(
            modalias_in(&slot, "\\_SB.PCI0").as_deref() == Some("acpi:PNP0A08:PNP0A03:"),
            "recorded modalias",
        )?;
        check(
            modalias_in(&slot, "\\_SB.SCU0").is_none(),
            "modalias of a device that is not present",
        )?;
        check(
            modalias_in(&slot, "\\_SB.MISS").is_none(),
            "modalias of an unknown object",
        )?;
        Ok(())
    })())
}
kernel_test_in!("filesystem/sysfs_acpi", smoke_sysfs_acpi_companion_modalias);

/// `acpi_create_platform_device`: named like the ACPI device, under the
/// primary physical node of its ACPI parent or `/sys/devices/platform`,
/// bound to the companion; none for a device that is not present, an
/// unknown object, or a device that already has another physical node.
fn smoke_sysfs_acpi_platform_device() -> TestResult {
    let slot: Slot = IrqSafeSpinLock::new(None);
    let root = Kobject::new_root("acpi-platform-test");
    publish_in(&slot, root.clone(), fixture());
    result((|| {
        let pdev = platform_device_in(&slot, "\\_SB.PCI0", "narf-test")
            .ok_or("no platform device for a present device")?;
        check(
            Arc::ptr_eq(&pdev, &walk(&root, &["devices", "platform", "PNP0A08:00"])?),
            "not under /sys/devices/platform",
        )?;
        check(
            pdev.get_symlink("subsystem").as_deref() == Some("../../../bus/platform"),
            "subsystem link",
        )?;
        check(
            walk(&root, &["bus", "platform", "devices"])?
                .get_symlink("PNP0A08:00")
                .as_deref()
                == Some("../../../devices/platform/PNP0A08:00"),
            "/sys/bus/platform/devices link",
        )?;
        check(
            pdev.attr_show("modalias").as_deref() == Some("acpi:PNP0A08:PNP0A03:\n")
                && pdev.attr_show("uevent").as_deref()
                    == Some("DRIVER=narf-test\nMODALIAS=acpi:PNP0A08:PNP0A03:\n"),
            "modalias / uevent",
        )?;
        check(
            pdev.get_symlink("firmware_node").as_deref()
                == Some("../../LNXSYSTM:00/LNXSYBUS:00/PNP0A08:00"),
            "firmware_node",
        )?;
        check(
            platform_device_in(&slot, "\\_SB.PCI0", "narf-test")
                .is_some_and(|again| Arc::ptr_eq(&again, &pdev)),
            "second call made another device",
        )?;
        // The ACPI parent's primary physical node is the parent.
        let child = platform_device_in(&slot, "\\_SB.PCI0.P0ST", "narf-test")
            .ok_or("no platform device for the child")?;
        check(
            Arc::ptr_eq(
                &child,
                &walk(&root, &["devices", "platform", "PNP0A08:00", "LNXPOWER:00"])?,
            ),
            "not under the parent's physical node",
        )?;
        check(
            platform_device_in(&slot, "\\_SB.SCU0", "narf-test").is_none()
                && platform_device_in(&slot, "\\_SB.MISS", "narf-test").is_none(),
            "platform device for an absent or unknown device",
        )?;
        unbind_in(&slot, &pdev);
        let host = get_or_create_child(&get_or_create_child(&root, "devices"), "pci0000:00");
        check(bind_in(&slot, &host, "\\_SB.PCI0").is_ok(), "bind host")?;
        check(
            platform_device_in(&slot, "\\_SB.PCI0", "narf-test").is_none(),
            "platform device beside another physical node",
        )?;
        Ok(())
    })())
}
kernel_test_in!("filesystem/sysfs_acpi", smoke_sysfs_acpi_platform_device);
