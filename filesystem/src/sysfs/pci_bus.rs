// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PCI bus-level projection: `/sys/bus/pci/{rescan,drivers_probe}`,
//! `/sys/bus/pci/slots/`, `/sys/bus/pci/drivers/<drv>/{bind,unbind,
//! new_id,remove_id}` and `/sys/kernel/iommu_groups/`, kept in step with
//! the bus crate's add / remove / bind / unbind events.
//!
//! Linux: `pci_bus_attrs` (`drivers/pci/pci-sysfs.c`), `bus_add_probe_files`
//! and the driver `bind` / `unbind` attributes (`drivers/base/bus.c`),
//! `pci_drv_attrs` (`drivers/pci/pci-driver.c`), `pci_slot_ktype`
//! (`drivers/pci/slot.c`), `iommu_group_ktype` / `iommu_group_attr_*`
//! (`drivers/iommu/iommu.c`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bus::pci_events::PciEvent;
use narf_bus::registry::BusRegistryCap;
use narf_bus::{BusDevice, BusKind};
use narf_capabilities::{Cap, Grant};

use super::pci_dev::{add_store_attr, device_kobj, errno};
use super::{
    bin_ops, get_or_create_child, get_root, kobject_add_attr, kobject_add_writable_attr,
    kobject_emit_uevent, pci_host_name, pci_slot_name, Kobject,
};
use crate::uevent::UeventAction;
use crate::FsError;

/// The registry authority for the PCI writes userspace makes through
/// sysfs. Every such file is root-only (0200 / 0220 / 0644); sysfs brokers
/// them with the bootstrap authority, the trust boundary the bus crate's
/// own hot-plug dispatcher uses for the same attach / detach operations.
pub(super) fn authority() -> Cap<BusRegistryCap, Grant> {
    narf_bus::bootstrap_registry_authority()
}

fn name_arg(buf: &[u8]) -> Result<&str, FsError> {
    core::str::from_utf8(buf).map_err(|_| FsError::NoDevice)
}

/// Publish the bus-level files and install the event hooks. Idempotent:
/// runs at the end of every PCI populate.
pub(super) fn populate() {
    narf_bus::pci_events::set_hook(on_event);
    narf_interrupts::irq_desc::set_msi_change_hook(on_msi_change);
    let root = get_root();
    let bus = get_or_create_child(&root, "bus");
    let pci = get_or_create_child(&bus, "pci");
    // `rescan_store`: any nonzero value rescans every host bridge.
    add_store_attr(&pci, "rescan", 0o200, |buf| {
        if super::pci_dev::kstrtoul0(buf)? != 0 {
            narf_bus::pci_remove::rescan_all(&authority()).map_err(errno)?;
        }
        Ok(())
    });
    // `drivers_probe_store`.
    add_store_attr(&pci, "drivers_probe", 0o200, |buf| {
        narf_bus::pci_driver_core::drivers_probe(&authority(), name_arg(buf)?).map_err(errno)
    });
    sync_drivers();
    sync_slots();
    sync_iommu_groups();
}

/// `/sys/bus/pci/drivers/<drv>/`: one directory per registered PCI driver
/// (`bus_add_driver`), with `bind` / `unbind` (`driver_attach` on a named
/// function, `device_driver_detach`) and `new_id` / `remove_id`; a driver
/// that unregistered loses its directory.
fn sync_drivers() {
    let root = get_root();
    let bus = get_or_create_child(&root, "bus");
    let pci = get_or_create_child(&bus, "pci");
    let drivers = get_or_create_child(&pci, "drivers");
    let names = narf_bus::pci_driver_core::driver_names();
    for name in &names {
        let name: &'static str = name;
        let dir = get_or_create_child(&drivers, name);
        add_store_attr(&dir, "bind", 0o200, move |buf| {
            narf_bus::pci_driver_core::bind(&authority(), name, name_arg(buf)?).map_err(errno)
        });
        add_store_attr(&dir, "unbind", 0o200, move |buf| {
            narf_bus::pci_driver_core::unbind(&authority(), name, name_arg(buf)?).map_err(errno)
        });
        add_store_attr(&dir, "new_id", 0o200, move |buf| {
            narf_bus::pci_driver_core::new_id(&authority(), name, buf).map_err(errno)
        });
        add_store_attr(&dir, "remove_id", 0o200, move |buf| {
            narf_bus::pci_driver_core::remove_id(name, buf).map_err(errno)
        });
    }
    for child in drivers.child_names() {
        if !names.iter().any(|n| *n == child) {
            drivers.remove_child(&child);
        }
    }
}

/// `/sys/bus/pci/slots/<name>/{address,max_bus_speed,cur_bus_speed}`.
fn sync_slots() {
    let root = get_root();
    let bus = get_or_create_child(&root, "bus");
    let pci = get_or_create_child(&bus, "pci");
    let slots_dir = get_or_create_child(&pci, "slots");
    let slots = narf_bus::pci_slot::slots();
    for slot in &slots {
        let dir = get_or_create_child(&slots_dir, &slot.name);
        let s = slot.clone();
        kobject_add_attr(&dir, "address", move || s.address());
        let s = slot.clone();
        kobject_add_attr(&dir, "max_bus_speed", move || s.max_bus_speed());
        let s = slot.clone();
        kobject_add_attr(&dir, "cur_bus_speed", move || s.cur_bus_speed());
    }
    for child in slots_dir.child_names() {
        if !slots.iter().any(|s| s.name == child) {
            slots_dir.remove_child(&child);
        }
    }
}

/// `/sys/kernel/iommu_groups/` (always present with IOMMU support;
/// empty while the IOMMU translates nothing): one directory per group
/// with `devices/<BDF>` links, `type` and `reserved_regions`, and every
/// member's `iommu_group` link.
fn sync_iommu_groups() {
    let root = get_root();
    let kernel = get_or_create_child(&root, "kernel");
    let groups_dir = get_or_create_child(&kernel, "iommu_groups");
    let groups = narf_bus::iommu_group::groups();
    let mut names: Vec<String> = Vec::new();
    for (id, members) in &groups {
        let name = format!("{id}");
        let dir = get_or_create_child(&groups_dir, &name);
        let devices = get_or_create_child(&dir, "devices");
        let mut links: Vec<String> = Vec::new();
        for d in members {
            let BusKind::Pcie { addr, .. } = d.kind else {
                continue;
            };
            let slot = pci_slot_name(addr);
            devices.add_symlink(
                slot.clone(),
                format!("../../../../devices/{}/{slot}", pci_host_name(addr)),
            );
            links.push(slot);
        }
        for link in devices.symlink_names() {
            if !links.contains(&link) {
                devices.remove_symlink(&link);
            }
        }
        let m = members.clone();
        kobject_add_writable_attr(
            &dir,
            "type",
            || format!("{}\n", narf_bus::iommu_group::type_show()),
            move |buf| narf_bus::iommu_group::type_store(&m, buf).map_err(errno),
        );
        let m = members.clone();
        kobject_add_attr(&dir, "reserved_regions", move || {
            narf_bus::iommu_group::reserved_regions(&m)
        });
        names.push(name);
    }
    for child in groups_dir.child_names() {
        if !names.contains(&child) {
            groups_dir.remove_child(&child);
        }
    }
    for d in narf_bus::snapshot() {
        let BusKind::Pcie { addr, .. } = d.kind else {
            continue;
        };
        if let Some(kobj) = device_kobj(addr) {
            super::pci_dev::sync_iommu_group_link(&kobj, &d);
        }
    }
}

/// `device_del` for a removed function: the uevent, its kobject, the bus
/// and driver links to it.
fn removed(d: &BusDevice) {
    let BusKind::Pcie { addr, .. } = d.kind else {
        return;
    };
    let slot = pci_slot_name(addr);
    if let Some(kobj) = device_kobj(addr) {
        kobject_emit_uevent(&kobj, UeventAction::Remove);
        clear_bin_ops(&kobj);
    }
    let root = get_root();
    if let Some(host) = root
        .get_child("devices")
        .and_then(|d| d.get_child(&pci_host_name(addr)))
    {
        host.remove_child(&slot);
    }
    if let Some(pci) = root.get_child("bus").and_then(|b| b.get_child("pci")) {
        if let Some(devices) = pci.get_child("devices") {
            devices.remove_symlink(&slot);
        }
        if let Some(drivers) = pci.get_child("drivers") {
            for name in drivers.child_names() {
                if let Some(dir) = drivers.get_child(&name) {
                    dir.remove_symlink(&slot);
                }
            }
        }
    }
}

fn clear_bin_ops(kobj: &Arc<Kobject>) {
    bin_ops::clear_all(kobj);
    for name in kobj.child_names() {
        if let Some(child) = kobj.get_child(&name) {
            clear_bin_ops(&child);
        }
    }
}

/// `device_release_driver`: the `driver` link and the driver's link to
/// the function go.
fn unbound(d: &BusDevice, driver: &str) {
    let BusKind::Pcie { addr, .. } = d.kind else {
        return;
    };
    if let Some(kobj) = device_kobj(addr) {
        kobj.remove_symlink("driver");
    }
    let dir = get_root()
        .get_child("bus")
        .and_then(|b| b.get_child("pci"))
        .and_then(|p| p.get_child("drivers"))
        .and_then(|d| d.get_child(driver));
    if let Some(dir) = dir {
        dir.remove_symlink(&pci_slot_name(addr));
    }
}

fn on_event(ev: &PciEvent) {
    match ev {
        PciEvent::Added(d) => {
            // `device_add`: this function's kobject and attributes, its
            // slot and IOMMU group, then KOBJ_ADD.
            super::populate_pci_function(d.addr);
            sync_slots();
            sync_iommu_groups();
            if let BusKind::Pcie { addr, .. } = d.kind {
                if let Some(kobj) = device_kobj(addr) {
                    kobject_emit_uevent(&kobj, UeventAction::Add);
                }
            }
        }
        PciEvent::Removed(d) => {
            removed(d);
            sync_slots();
            sync_iommu_groups();
        }
        PciEvent::Bound(..) => super::publish_pci_driver_bindings(),
        PciEvent::Unbound(d, driver) => unbound(d, driver),
        PciEvent::DriversChanged => sync_drivers(),
    }
}

fn on_msi_change(dev_name: &str) {
    let Some(d) = narf_bus::find_pci_device(dev_name) else {
        return;
    };
    let BusKind::Pcie { addr, .. } = d.kind else {
        return;
    };
    if let Some(kobj) = device_kobj(addr) {
        super::pci_dev::sync_msi_irqs(&kobj, addr);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "pci_sysfs_tests.rs"]
mod tests;
