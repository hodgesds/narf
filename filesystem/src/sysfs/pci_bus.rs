// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PCI bus-level projection:
//! `/sys/bus/pci/{rescan,drivers_probe,drivers_autoprobe}`,
//! `/sys/bus/pci/slots/`, `/sys/bus/pci/drivers/<drv>/{bind,unbind,
//! new_id,remove_id}` and `/sys/kernel/iommu_groups/`, kept in step with
//! the bus crate's add / remove / bind / unbind events.
//!
//! Linux: `pci_bus_attrs` (`drivers/pci/pci-sysfs.c`), `bus_add_probe_files`
//! and the driver `bind` / `unbind` attributes (`drivers/base/bus.c`),
//! `pci_drv_attrs` (`drivers/pci/pci-driver.c`), `pci_slot_ktype`
//! (`drivers/pci/slot.c`), `iommu_group_ktype` / `iommu_group_attr_*`
//! (`drivers/iommu/iommu.c`).
//!
//! Bind, unbind, driver-set and MSI-vector changes are reported from
//! inside driver paths — a probe that enables MSI, possibly holding its
//! own spinlock — so their sysfs updates are queued ([`defer`]) and
//! applied in order outside them ([`apply_pending`]): by a `system_wq`
//! work, by every PCI sysfs write once its bus operation returned (so a
//! write's own effect is visible when it completes), and before an add
//! or remove. Add and remove are applied inline: `pci_remove` reports
//! them from a rescan or remove, outside any probe and holding no
//! spinlock (its rescan-remove and device locks are flag locks), and a
//! re-added function's first populate — the one that sizes its BARs —
//! must land before `device_attach` can hand it to a driver.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbVec;

use narf_bus::pci_events::PciEvent;
use narf_bus::registry::BusRegistryCap;
use narf_bus::{BusDevice, BusKind, PcieAddr};
use narf_capabilities::{Cap, Grant};
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::workqueue::{self, WorkFn, WorkRef, WorkStruct};

use super::pci_dev::{add_store_attr, device_kobj, errno};
use super::{
    bin_ops, get_or_create_child, get_root, kobject_add_attr, kobject_add_writable_attr,
    kobject_emit_uevent, kobject_emit_uevent_env, pci_host_name, pci_slot_name, Kobject,
};
use crate::uevent::UeventAction;
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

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
    // `drivers_autoprobe_show` / `_store` (drivers/base/bus.c): a first
    // byte of '0' turns it off, anything else on.
    kobject_add_writable_attr(
        &pci,
        "drivers_autoprobe",
        || {
            format!(
                "{}\n",
                u8::from(narf_bus::pci_driver_core::drivers_autoprobe())
            )
        },
        |buf| {
            narf_bus::pci_driver_core::set_drivers_autoprobe(buf.first() != Some(&b'0'));
            Ok(())
        },
    );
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
        // device_del → acpi_device_notify_remove → acpi_unbind_one.
        super::acpi_bus::acpi_unbind_one(&kobj);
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

fn clear_bin_ops(kobj: &TcbArc<Kobject>) {
    bin_ops::clear_all(kobj);
    for name in kobj.child_names() {
        if let Some(child) = kobj.get_child(&name) {
            clear_bin_ops(&child);
        }
    }
}

/// `/sys/bus/pci/drivers/<driver>/`, created with the driver's link.
fn driver_dir(driver: &str) -> TcbArc<Kobject> {
    let root = get_root();
    let bus = get_or_create_child(&root, "bus");
    let pci = get_or_create_child(&bus, "pci");
    let drivers = get_or_create_child(&pci, "drivers");
    get_or_create_child(&drivers, driver)
}

/// `driver_bound`: `driver_sysfs_add`'s `driver` link and the driver's
/// link to the function (while `driver` still has it), then KOBJ_BIND
/// with `DRIVER=<driver>` (`dev_uevent` adds it for a bound device).
fn bound(d: &BusDevice, driver: &'static str) {
    let BusKind::Pcie { addr, .. } = d.kind else {
        return;
    };
    let Some(kobj) = device_kobj(addr) else {
        return;
    };
    if narf_bus::pci_driver_core::bound_driver(d.addr) == Some(driver) {
        let slot = pci_slot_name(addr);
        driver_dir(driver).add_symlink(
            slot.clone(),
            format!("../../../../devices/{}/{slot}", pci_host_name(addr)),
        );
        kobj.add_symlink("driver", format!("../../../bus/pci/drivers/{driver}"));
    }
    kobject_emit_uevent_env(&kobj, UeventAction::Bind, &[("DRIVER", driver)]);
}

/// `__device_release_driver`: `driver_sysfs_remove` drops the `driver`
/// link and the driver's link to the function (unless the same driver
/// has bound it again since), then KOBJ_UNBIND — without `DRIVER=` (the
/// driver pointer is already cleared) or `MODALIAS=` (`zap_modalias_env`).
fn unbound(d: &BusDevice, driver: &str) {
    let BusKind::Pcie { addr, .. } = d.kind else {
        return;
    };
    let kobj = device_kobj(addr);
    if narf_bus::pci_driver_core::bound_driver(d.addr) != Some(driver) {
        let link = format!("../../../bus/pci/drivers/{driver}");
        if let Some(kobj) = kobj
            .as_ref()
            .filter(|k| k.get_symlink("driver") == Some(link))
        {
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
    if let Some(kobj) = kobj {
        kobject_emit_uevent(&kobj, UeventAction::Unbind);
    }
}

/// `device_add` for a function a rescan found: this function's kobject
/// and attributes, its slot and IOMMU group, then KOBJ_ADD.
fn added(d: &BusDevice) {
    super::populate_pci_function(d.addr);
    sync_slots();
    sync_iommu_groups();
    if let BusKind::Pcie { addr, .. } = d.kind {
        if let Some(kobj) = device_kobj(addr) {
            kobject_emit_uevent(&kobj, UeventAction::Add);
        }
    }
}

/// A sysfs update reported from a driver path, applied later.
#[derive(Copy, Clone, Debug)]
enum Pending {
    Bound(BusDevice, &'static str),
    Unbound(BusDevice, &'static str),
    DriversChanged,
    Msi(PcieAddr),
}

static PENDING: IrqSafeSpinLock<TcbVec<Pending>> = IrqSafeSpinLock::new(TcbVec::new());

/// Held by the one context applying [`PENDING`], so updates land in the
/// order they were reported.
static APPLYING: AtomicBool = AtomicBool::new(false);

/// How long a PCI sysfs write waits for another context's apply.
const APPLY_WAIT_MS: u64 = 10_000;

static APPLY_WORK: WorkStruct = WorkStruct::new(WorkFn::Sync(apply_work));

fn apply_work(_: WorkRef) {
    apply_pending();
}

/// Queue `update` and kick the work that applies it. Takes only the queue
/// lock and the workqueue's pool lock (both leaf locks, callable with a
/// driver's spinlock held); a duplicate state sync already queued is not
/// queued twice.
fn defer(update: Pending) {
    {
        let mut q = PENDING.lock();
        let queued = q.iter().any(|p| match (p, &update) {
            (Pending::DriversChanged, Pending::DriversChanged) => true,
            (Pending::Msi(a), Pending::Msi(b)) => a == b,
            _ => false,
        });
        if queued {
            return;
        }
        q.push(update);
    }
    // Before the workqueues exist (early boot) this queues nothing; the
    // next PCI sysfs write, add or remove applies the queue, and the Late
    // `publish_pci_driver_bindings` covers boot-time bindings.
    // SAFETY: a static work is never moved or freed.
    let _ = unsafe { workqueue::queue_work(workqueue::system_wq(), &APPLY_WORK) };
}

/// Apply every queued update, in order. Returns once the queue is empty,
/// waiting (bounded) for another context that is applying it. Must not be
/// called with a spinlock held or from an applied update.
pub(super) fn apply_pending() {
    let take = || {
        APPLYING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    };
    if !take() {
        let mut taken = false;
        let _ = narf_scheduler::responsive_spin_until(
            || {
                taken = take();
                taken
            },
            narf_time::Deadline::after_ms(APPLY_WAIT_MS),
        );
        if !taken {
            return;
        }
    }
    loop {
        let batch = core::mem::take(&mut *PENDING.lock());
        if batch.is_empty() {
            break;
        }
        for update in batch {
            match update {
                Pending::Bound(d, driver) => bound(&d, driver),
                Pending::Unbound(d, driver) => unbound(&d, driver),
                Pending::DriversChanged => sync_drivers(),
                Pending::Msi(addr) => {
                    if let Some(kobj) = device_kobj(addr) {
                        super::pci_dev::sync_msi_irqs(&kobj, addr);
                    }
                }
            }
        }
    }
    APPLYING.store(false, Ordering::Release);
}

fn on_event(ev: &PciEvent) {
    match *ev {
        PciEvent::Added(d) => {
            apply_pending();
            added(&d);
        }
        PciEvent::Removed(d) => {
            apply_pending();
            removed(&d);
            sync_slots();
            sync_iommu_groups();
        }
        PciEvent::Bound(d, driver) => defer(Pending::Bound(d, driver)),
        PciEvent::Unbound(d, driver) => defer(Pending::Unbound(d, driver)),
        PciEvent::DriversChanged => defer(Pending::DriversChanged),
    }
}

/// `pci_name` (`ssss:bb:dd.f`, hex) back to the function's address,
/// without touching the registry: the MSI hook runs inside a driver's
/// vector setup.
fn parse_pci_name(name: &str) -> Option<PcieAddr> {
    let (segment, rest) = name.split_once(':')?;
    let (bus, rest) = rest.split_once(':')?;
    let (device, function) = rest.split_once('.')?;
    Some(PcieAddr::new(
        u16::from_str_radix(segment, 16).ok()?,
        u8::from_str_radix(bus, 16).ok()?,
        u8::from_str_radix(device, 16).ok()?,
        u8::from_str_radix(function, 16).ok()?,
    ))
}

fn on_msi_change(dev_name: &str) {
    if let Some(addr) = parse_pci_name(dev_name) {
        defer(Pending::Msi(addr));
    }
}

#[cfg(feature = "kernel-test")]
#[path = "pci_sysfs_tests.rs"]
mod tests;
