// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI device objects and their physical nodes: drivers/acpi/scan.c
// (acpi_scan_init), drivers/acpi/glue.c (acpi_device_notify →
// acpi_bind_one), drivers/pci/pci-acpi.c (pci_set_acpi_fwnode,
// acpi_pci_find_companion), drivers/acpi/pci_root.c (acpi_pci_root_create:
// the host bridge's companion) and drivers/acpi/acpi_platform.c
// (acpi_create_platform_device).
// Linux kernel credits: see LICENSES.md.

//! The glue between the ACPI namespace scan (`narf-aml`), its sysfs
//! projection (`narf-filesystem`) and the physical devices that have an ACPI
//! companion.
//!
//! [`init`] is `acpi_scan_init`: it enumerates the namespace once
//! (`narf_aml::acpi_scan::acpi_bus_scan`), publishes the devices under
//! `/sys/devices/LNXSYSTM:00` and `/sys/bus/acpi`, and installs the PCI
//! function hook that binds each function to its companion
//! (`pci_set_acpi_fwnode` → `acpi_bind_one`): the child of the parent
//! bridge's companion whose `_ADR` is the function's slot and function,
//! starting from the PCI root whose `_SEG` / `_BBN` names the root bus. A
//! root-bus function also binds the host bridge `pci<seg>:<bus>`. All of
//! it reads the scan's record: no AML runs after the scan.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_aml::acpi_scan::{self, AcpiDevice, Evaluated};
use narf_bus::{BusDevice, BusKind};
use narf_filesystem::sysfs::acpi_bus::{
    acpi_bind_one, acpi_primary_physical_node, publish_acpi_devices, set_acpi_power_state_hook,
    AcpiSysfsDevice,
};
use narf_filesystem::sysfs::{get_root, install_pci_function_hook, Kobject};
use narf_lib::tcb_arena::TcbArc;

fn recorded<T: Clone>(e: &Evaluated<T>) -> Option<Option<T>> {
    match e {
        Evaluated::Absent => None,
        Evaluated::Failed => Some(None),
        Evaluated::Value(v) => Some(Some(v.clone())),
    }
}

/// The sysfs view of one scanned device.
pub fn sysfs_device(dev: &AcpiDevice) -> AcpiSysfsDevice {
    AcpiSysfsDevice {
        name: dev.name.clone(),
        parent: dev.parent,
        handle: dev.handle.clone(),
        path: dev.path(),
        ids: dev.ids.clone(),
        modalias: dev.pnp_modalias(),
        adr: dev.adr,
        uid: dev.uid.clone(),
        cid: recorded(&dev.cid),
        status: recorded(&dev.sta),
        description: recorded(&dev.description),
        sun: recorded(&dev.sun),
        hrv: recorded(&dev.hrv),
        ejectable: dev.ejectable,
        power_manageable: dev.power_manageable,
        power_resources: dev.has_power_resources.then(|| dev.power_resources.clone()),
        wakeup_resources: dev.wakeup_resources.clone(),
    }
}

/// `adev->power.state`, kept by `narf-power` for a device whose driver
/// used device PM.
fn power_state(handle: &str) -> Option<u8> {
    narf_power::acpi_device_pm::cached_firmware_device(handle).map(|d| d.power_state())
}

/// `acpi_scan_init` (Stage::Subsys, after the namespace load and PCI
/// enumeration of `bare_main`).
pub fn init() -> narf_init::InitResult {
    let devices = acpi_scan::acpi_bus_scan();
    if devices.is_empty() {
        return narf_init::InitResult::NotPresent;
    }
    publish_pci_root_nodes(&devices);
    publish_acpi_devices(devices.iter().map(sysfs_device).collect());
    set_acpi_power_state_hook(power_state);
    install_pci_function_hook(bind_pci_function);
    narf_init::InitResult::Ok
}

/// `pci_acpi_scan_root`'s node for every present PCI root: `acpi_get_node`
/// (its `_PXM`, or its nearest ancestor's, through SRAT), `NUMA_NO_NODE`
/// when the proximity domain names no node (`!node_online(node)`).
fn publish_pci_root_nodes(devices: &[AcpiDevice]) {
    for dev in devices.iter().filter(|d| d.present()) {
        let Some((segment, bus)) = dev.pci_root else {
            continue;
        };
        let node = dev.pxm.and_then(narf_acpi::node_for_pxm);
        narf_bus::numa::set_pci_root_node(segment, bus, node);
    }
}

/// `pci_is_bridge`: a type-1 header.
fn is_bridge(device: &BusDevice) -> bool {
    narf_bus::pci::bridge_bus_range(device).is_some()
}

/// The ACPI companion of PCI function `device` (`acpi_pci_find_companion`
/// at every hop down from the host bridge). `None` when a hop has no
/// matching child.
pub fn pci_companion(devices: &[AcpiDevice], device: &BusDevice) -> Option<usize> {
    let mut chain: Vec<BusDevice> = alloc::vec![*device];
    while let Some(up) = narf_bus::pci::upstream_bridge(chain.last()?) {
        if chain.len() > 256 {
            return None;
        }
        chain.push(up);
    }
    chain.reverse();
    let BusKind::Pcie { addr: top, .. } = chain.first()?.kind else {
        return None;
    };
    let mut companion = acpi_scan::pci_root(devices, top.segment, top.bus)?;
    for (depth, hop) in chain.iter().enumerate() {
        let BusKind::Pcie { addr, .. } = hop.kind else {
            return None;
        };
        let adr = u64::from(addr.device) << 16 | u64::from(addr.function);
        let child = acpi_scan::find_child_device(devices, companion, adr, is_bridge(hop))?;
        // A root-bus `_ADR` of 0 on an object with a `_HID` names no PCI
        // function.
        if depth == 0 && adr == 0 && devices[child].platform_id {
            return None;
        }
        companion = child;
    }
    Some(companion)
}

/// The PCI function hook: `acpi_bind_one` for the function and, on a root
/// bus, for its host bridge (`acpi_pci_root_create`).
fn bind_pci_function(kobj: &TcbArc<Kobject>, device: BusDevice) {
    let Some(devices) = acpi_scan::scanned() else {
        return;
    };
    let BusKind::Pcie { addr, .. } = device.kind else {
        return;
    };
    if narf_bus::pci::upstream_bridge(&device).is_none() {
        let root = acpi_scan::pci_root(&devices, addr.segment, addr.bus);
        let host = get_root()
            .get_child("devices")
            .and_then(|d| d.get_child(&host_bridge_name(addr.segment, addr.bus)));
        if let (Some(root), Some(host)) = (root, host) {
            if let Some(handle) = devices[root].handle.as_deref() {
                let _ = acpi_bind_one(&host, handle);
            }
        }
    }
    let handle = pci_companion(&devices, &device).and_then(|i| devices[i].handle.as_deref());
    if let Some(handle) = handle {
        let _ = acpi_bind_one(kobj, handle);
    }
}

/// The host bridge device's name, `pci%04x:%02x` (`pci_register_host_bridge`).
pub fn host_bridge_name(segment: u16, bus: u8) -> String {
    format!("pci{segment:04x}:{bus:02x}")
}

/// `dev_name(&adev->dev)` of namespace object `handle`, once scanned.
pub fn device_name(handle: &str) -> Option<String> {
    acpi_scan::device_name(handle)
}

/// The PNP modalias of the scanned device of `handle` (`acpi:<id>:…`),
/// when it has one.
pub fn device_modalias(handle: &str) -> Option<String> {
    let devices = acpi_scan::scanned()?;
    let i = acpi_scan::find(&devices, handle)?;
    Some(devices[i].pnp_modalias()).filter(|m| !m.is_empty())
}

/// `acpi_create_platform_device`'s parent: the primary physical node of the
/// ACPI parent of `handle`, when it has one.
pub fn platform_parent(handle: &str) -> Option<TcbArc<Kobject>> {
    let devices = acpi_scan::scanned()?;
    let i = acpi_scan::find(&devices, handle)?;
    let parent = devices[i].parent?;
    acpi_primary_physical_node(devices[parent].handle.as_deref()?)
}

#[cfg(feature = "kernel-test")]
#[path = "acpi_bus_sysfs_tests.rs"]
mod tests;
