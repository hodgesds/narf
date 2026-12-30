// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI device objects in sysfs: drivers/acpi/device_sysfs.c
// (acpi_attrs, acpi_show_attr, path_show / acpi_object_path, hid_show,
// cid_show, modalias_show / __acpi_device_modalias, adr_show, uid_show,
// sun_show, hrv_show, status_show, description_show, eject_store,
// power_state_show, __acpi_device_uevent_modalias), drivers/acpi/power.c
// (acpi_power_add_remove_device, acpi_power_expose_list), drivers/acpi/glue.c
// (acpi_bind_one, acpi_unbind_one, acpi_physnode_link_name), drivers/acpi/bus.c
// (acpi_bus_get_primary_device, acpi_power_state_string) and
// drivers/acpi/scan.c (acpi_init_device_object, acpi_device_add).
// Linux kernel credits: see LICENSES.md.

//! `/sys/bus/acpi` and the ACPI device hierarchy under
//! `/sys/devices/LNXSYSTM:00`.
//!
//! The ACPI glue hands [`publish_acpi_devices`] the device objects its
//! namespace scan enumerated, parents before children; each becomes a
//! directory nested under its parent's, with Linux's `device_sysfs.c`
//! attributes, a `subsystem` link, `uevent`, the `power_resources_<state>`
//! groups and a `/sys/bus/acpi/devices/<name>` link. Every value was
//! recorded at enumeration: reading a file never runs AML.
//!
//! [`acpi_bind_one`] ties a physical device's directory to its ACPI
//! companion the way `glue.c` does: `firmware_node` in the device,
//! `physical_node[N]` (lowest free `N`) in the ACPI device.
//! [`acpi_primary_physical_node`] is `acpi_bus_get_primary_device`.
//!
//! LINUX-GAP: no ACPI driver binds to an ACPI device object in NARF, so no
//! directory has a `driver` link or a `DRIVER=` uevent line, and
//! `/sys/bus/acpi/drivers` is empty. There is no `power/` directory, as in
//! Linux (`device_set_pm_not_required`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use super::block_host::rel_link;
use super::{
    get_or_create_child, get_root, kobject_add_attr, kobject_add_fallible_attr,
    kobject_add_uevent_attr, register_provider, Kobject, SysfsProvider,
};
use crate::uevent::uevent_value;
use crate::FsError;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// One `struct acpi_device` as its sysfs directory shows it, recorded at
/// enumeration. An optional object is `None` when it does not exist (no
/// file), `Some(None)` when its evaluation failed (the file reads `-EIO`).
#[derive(Clone, Debug, Default)]
pub struct AcpiSysfsDevice {
    /// `dev_name`.
    pub name: String,
    /// The parent's index in the list (an earlier entry); `None` for the
    /// root, which lives in `/sys/devices`.
    pub parent: Option<usize>,
    /// The namespace object, as the ACPI glue names it (binding key);
    /// `None` for the fixed-feature buttons.
    pub handle: Option<String>,
    /// `ACPI_FULL_PATHNAME` of the object (`path`).
    pub path: Option<String>,
    /// `pnp.ids`; `hid` and `modalias` exist when it is not empty.
    pub ids: Vec<String>,
    /// `create_pnp_modalias` (`acpi:<id>:…`, empty for a device that is
    /// not present).
    pub modalias: String,
    /// `_ADR` (`adr`).
    pub adr: Option<u64>,
    /// `_UID` (`uid`).
    pub uid: Option<String>,
    /// `_CID` as `cid_show` lists it.
    pub cid: Option<Option<Vec<String>>>,
    /// `_STA` (`status`).
    pub status: Option<Option<u64>>,
    /// `_STR` decoded (`description`).
    pub description: Option<Option<String>>,
    /// `_SUN` (`sun`).
    pub sun: Option<Option<u64>>,
    /// `_HRV` (`hrv`).
    pub hrv: Option<Option<u64>>,
    /// `_EJ0` exists (`eject`).
    pub ejectable: bool,
    /// `flags.power_manageable` (`power_state`).
    pub power_manageable: bool,
    /// `power.states[D0..=D3hot].resources` (indices) when
    /// `power.flags.power_resources`.
    pub power_resources: Option<[Vec<usize>; 4]>,
    /// `wakeup.resources` when `wakeup.flags.valid`.
    pub wakeup_resources: Option<Vec<usize>>,
}

/// `adev->power.state` of the ACPI device of a namespace object, `None`
/// when the device-PM owner has not initialised it.
pub type AcpiPowerStateHook = fn(&str) -> Option<u8>;

static POWER_STATE: IrqSafeSpinLock<Option<AcpiPowerStateHook>> = IrqSafeSpinLock::new(None);

/// Install the `power_state` source (`narf-power` keeps device PM).
pub fn set_acpi_power_state_hook(hook: AcpiPowerStateHook) {
    *POWER_STATE.lock() = Some(hook);
}

/// `acpi_power_state_string`.
pub fn acpi_power_state_string(state: u8) -> &'static str {
    match state {
        0 => "D0",
        1 => "D1",
        2 => "D2",
        3 => "D3hot",
        4 => "D3cold",
        _ => "(unknown)",
    }
}

/// `acpi_physnode_link_name`.
fn physnode_link_name(node_id: u32) -> String {
    if node_id == 0 {
        String::from("physical_node")
    } else {
        format!("physical_node{node_id}")
    }
}

/// `attr_groups[]` of `power.c`.
const POWER_GROUPS: [&str; 4] = [
    "power_resources_D0",
    "power_resources_D1",
    "power_resources_D2",
    "power_resources_D3hot",
];

#[derive(Debug)]
struct PhysicalNode {
    node_id: u32,
    dev: TcbWeak<Kobject>,
}

/// The published devices and their physical nodes.
#[derive(Debug)]
pub(super) struct Registry {
    root: TcbArc<Kobject>,
    devices: Arc<Vec<AcpiSysfsDevice>>,
    nodes: Vec<TcbArc<Kobject>>,
    /// `physical_node_list` of each device, sorted by `node_id`.
    physical: Vec<Vec<PhysicalNode>>,
}

pub(super) type Slot = IrqSafeSpinLock<Option<Registry>>;

static GLOBAL: Slot = IrqSafeSpinLock::new(None);

/// Publish the enumerated ACPI devices under `/sys/devices` and
/// `/sys/bus/acpi`, and keep them for every later sysfs populate. A second
/// call with other devices replaces the list and drops the bindings.
pub fn publish_acpi_devices(devices: Vec<AcpiSysfsDevice>) {
    publish_in(&GLOBAL, get_root(), devices);
    register_provider(SysfsProvider {
        name: "acpi-devices",
        populate: || populate_in(&GLOBAL),
    });
}

/// `acpi_bind_one(dev, ACPI device of handle)`: `firmware_node` in `dev`,
/// `physical_node[N]` in the ACPI device. `Ok` when `dev` is already bound
/// to it; `AlreadyExists` (`-EEXIST`) when bound to another; `NoDevice`
/// when `handle` has no ACPI device.
pub fn acpi_bind_one(dev: &TcbArc<Kobject>, handle: &str) -> Result<(), FsError> {
    bind_in(&GLOBAL, dev, handle)
}

/// `acpi_unbind_one(dev)`: drop both links of `dev`'s binding, if any.
pub fn acpi_unbind_one(dev: &Kobject) {
    unbind_in(&GLOBAL, dev);
}

/// `acpi_bus_get_primary_device`: the first physical node of the ACPI
/// device of `handle`.
pub fn acpi_primary_physical_node(handle: &str) -> Option<TcbArc<Kobject>> {
    primary_in(&GLOBAL, handle)
}

/// `ACPI_COMPANION(dev)`: the namespace object of the ACPI device `dev`
/// is bound to by [`acpi_bind_one`], if any.
pub fn acpi_companion(dev: &Kobject) -> Option<String> {
    companion_in(&GLOBAL, dev)
}

/// The directory of the ACPI device of `handle`.
pub fn acpi_device_kobj(handle: &str) -> Option<TcbArc<Kobject>> {
    let guard = GLOBAL.lock();
    let reg = guard.as_ref()?;
    index_of(reg, handle).and_then(|i| reg.nodes.get(i).cloned())
}

/// `acpi_device_modalias` of a device whose companion is the ACPI device
/// of `handle`: its recorded `acpi:<id>:…` string (no newline), `None`
/// when it has none.
pub fn acpi_device_modalias(handle: &str) -> Option<String> {
    modalias_in(&GLOBAL, handle)
}

pub(super) fn modalias_in(slot: &Slot, handle: &str) -> Option<String> {
    let guard = slot.lock();
    let reg = guard.as_ref()?;
    let i = index_of(reg, handle)?;
    Some(reg.devices[i].modalias.clone()).filter(|m| !m.is_empty())
}

/// `acpi_create_platform_device` for the ACPI device of `handle`, bound to
/// platform driver `driver`: a device named like the ACPI device, under
/// the primary physical node of its ACPI parent, else under
/// `/sys/devices/platform`, with `subsystem`, the
/// `/sys/bus/platform/devices` link, `modalias`, `uevent` (`DRIVER=`,
/// `MODALIAS=`) and `firmware_node`. Called again, it returns the same
/// device. `None` for a handle without a present ACPI device, or one that
/// already has another physical node (Linux creates none then).
///
/// LINUX-GAP: no `driver` link, `power/` group or resources; a parent
/// that Linux would give its own platform device sits under
/// `/sys/devices/platform` unless NARF created that device first.
pub fn acpi_platform_device(handle: &str, driver: &str) -> Option<TcbArc<Kobject>> {
    platform_device_in(&GLOBAL, handle, driver)
}

pub(super) fn platform_device_in(
    slot: &Slot,
    handle: &str,
    driver: &str,
) -> Option<TcbArc<Kobject>> {
    let (root, name, modalias, parent, existing) = {
        let guard = slot.lock();
        let reg = guard.as_ref()?;
        let i = index_of(reg, handle)?;
        let dev = &reg.devices[i];
        let existing: Vec<TcbArc<Kobject>> = reg
            .physical
            .get(i)
            .map(|list| list.iter().filter_map(|pn| pn.dev.upgrade()).collect())
            .unwrap_or_default();
        let parent = dev
            .parent
            .and_then(|p| reg.devices.get(p))
            .and_then(|p| p.handle.clone());
        (
            reg.root.clone(),
            dev.name.clone(),
            dev.modalias.clone(),
            parent,
            existing,
        )
    };
    // The modalias is empty for a device that is not present, which
    // acpi_bus_attach never enumerates.
    if modalias.is_empty() {
        return None;
    }
    if !existing.is_empty() {
        return existing.into_iter().find(|node| {
            node.name() == name
                && node
                    .get_symlink("subsystem")
                    .is_some_and(|l| l.ends_with("bus/platform"))
        });
    }
    let parent = parent
        .and_then(|h| primary_in(slot, &h))
        .unwrap_or_else(|| get_or_create_child(&get_or_create_child(&root, "devices"), "platform"));
    let node = get_or_create_child(&parent, &name);
    let bus = get_or_create_child(&get_or_create_child(&root, "bus"), "platform");
    let bus_devices = get_or_create_child(&bus, "devices");
    node.add_symlink("subsystem", rel_link(&node.path(), &bus.path()));
    bus_devices.add_symlink(name, rel_link(&bus_devices.path(), &node.path()));
    let alias = format!("{modalias}\n");
    kobject_add_attr(&node, "modalias", move || alias.clone());
    let modalias = uevent_value(&modalias);
    kobject_add_uevent_attr(&node, format!("DRIVER={driver}\nMODALIAS={modalias}\n"));
    let _ = bind_in(slot, &node, handle);
    Some(node)
}

pub(super) fn publish_in(slot: &Slot, root: TcbArc<Kobject>, devices: Vec<AcpiSysfsDevice>) {
    {
        let mut guard = slot.lock();
        // Publishing the same devices again keeps their bindings.
        let same = guard.as_ref().is_some_and(|reg| {
            TcbArc::ptr_eq(&reg.root, &root)
                && reg.devices.len() == devices.len()
                && reg
                    .devices
                    .iter()
                    .zip(&devices)
                    .all(|(a, b)| a.name == b.name && a.handle == b.handle)
        });
        let physical = match guard.take() {
            Some(reg) if same => reg.physical,
            _ => devices.iter().map(|_| Vec::new()).collect(),
        };
        *guard = Some(Registry {
            root,
            devices: Arc::new(devices),
            nodes: Vec::new(),
            physical,
        });
    }
    populate_in(slot);
}

fn index_of(reg: &Registry, handle: &str) -> Option<usize> {
    reg.devices
        .iter()
        .position(|d| d.handle.as_deref() == Some(handle))
}

/// `acpi_device_add` for every device, then the power resource groups
/// (`acpi_power_add_remove_device`). Idempotent.
pub(super) fn populate_in(slot: &Slot) {
    let Some((root, devices)) = slot
        .lock()
        .as_ref()
        .map(|reg| (reg.root.clone(), reg.devices.clone()))
    else {
        return;
    };
    let sys_devices = get_or_create_child(&root, "devices");
    let bus = get_or_create_child(&get_or_create_child(&root, "bus"), "acpi");
    let bus_devices = get_or_create_child(&bus, "devices");
    get_or_create_child(&bus, "drivers");
    let subsystem = bus.path();
    let mut nodes: Vec<TcbArc<Kobject>> = Vec::with_capacity(devices.len());
    for (i, dev) in devices.iter().enumerate() {
        let parent = match dev.parent {
            Some(p) if p < i => &nodes[p],
            _ => &sys_devices,
        };
        let node = get_or_create_child(parent, &dev.name);
        node.add_symlink("subsystem", rel_link(&node.path(), &subsystem));
        device_attrs(&node, dev);
        bus_devices.add_symlink(
            dev.name.clone(),
            rel_link(&bus_devices.path(), &node.path()),
        );
        nodes.push(node);
    }
    for (dev, node) in devices.iter().zip(&nodes) {
        if let Some(list) = &dev.wakeup_resources {
            expose_list(node, "power_resources_wakeup", list, &devices, &nodes);
        }
        if let Some(lists) = &dev.power_resources {
            for (group, list) in POWER_GROUPS.iter().zip(lists) {
                expose_list(node, group, list, &devices, &nodes);
            }
        }
    }
    if let Some(reg) = slot.lock().as_mut() {
        if Arc::ptr_eq(&reg.devices, &devices) {
            reg.nodes = nodes;
        }
    }
}

/// `acpi_power_expose_list`: a `group` directory linking each resource.
fn expose_list(
    node: &TcbArc<Kobject>,
    group: &str,
    list: &[usize],
    devices: &[AcpiSysfsDevice],
    nodes: &[TcbArc<Kobject>],
) {
    if list.is_empty() {
        return;
    }
    let dir = get_or_create_child(node, group);
    for &r in list {
        if let (Some(res), Some(res_node)) = (devices.get(r), nodes.get(r)) {
            dir.add_symlink(res.name.clone(), rel_link(&dir.path(), &res_node.path()));
        }
    }
}

fn eio() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

/// `"%llu\n"` of an integer object, `-EIO` when it failed.
fn integer_attr(node: &Kobject, name: &'static str, value: Option<Option<u64>>) {
    if let Some(value) = value {
        kobject_add_fallible_attr(node, name, move || {
            value.map(|v| format!("{v}\n")).ok_or_else(eio)
        });
    }
}

/// The `acpi_attrs` that `acpi_show_attr` makes visible, and `uevent`.
fn device_attrs(node: &TcbArc<Kobject>, dev: &AcpiSysfsDevice) {
    if let Some(path) = &dev.path {
        let text = format!("{path}\n");
        kobject_add_attr(node, "path", move || text.clone());
    }
    if let Some(hid) = dev.ids.first() {
        let text = format!("{hid}\n");
        kobject_add_attr(node, "hid", move || text.clone());
        // __acpi_device_modalias: the PNP modalias and a newline, nothing
        // for a device that is not present.
        let text = if dev.modalias.is_empty() {
            String::new()
        } else {
            format!("{}\n", dev.modalias)
        };
        kobject_add_attr(node, "modalias", move || text.clone());
    }
    if let Some(cid) = &dev.cid {
        // cid_show: nothing when `_CID` did not evaluate.
        let text = match cid {
            Some(list) if !list.is_empty() => format!("{}\n", list.join(",")),
            _ => String::new(),
        };
        kobject_add_attr(node, "cid", move || text.clone());
    }
    if let Some(description) = dev.description.clone() {
        kobject_add_fallible_attr(node, "description", move || {
            description
                .as_ref()
                .map(|s| format!("{s}\n"))
                .ok_or_else(eio)
        });
    }
    if let Some(adr) = dev.adr {
        let text = if adr > u64::from(u32::MAX) {
            format!("0x{adr:016x}\n")
        } else {
            format!("0x{adr:08x}\n")
        };
        kobject_add_attr(node, "adr", move || text.clone());
    }
    if let Some(uid) = &dev.uid {
        let text = format!("{uid}\n");
        kobject_add_attr(node, "uid", move || text.clone());
    }
    integer_attr(node, "sun", dev.sun);
    integer_attr(node, "hrv", dev.hrv);
    // LINUX-GAP: status_show evaluates `_STA` on every read; NARF shows
    // the value evaluated at enumeration. AML evaluation can wait on AML
    // Mutexes and Embedded Controller transactions, and a sysfs read does
    // not run it.
    integer_attr(node, "status", dev.status);
    if dev.ejectable {
        // DEVICE_ATTR_WO(eject): mode 0200, no show.
        kobject_add_fallible_attr(node, "eject", || Err(FsError::PermissionDenied));
        node.modes.lock().insert("eject", 0o200);
        node.store_attrs.lock().insert(
            "eject",
            crate::published::store(|buf: &[u8]| {
                if buf.first() != Some(&b'1') {
                    return Err(FsError::InvalidData);
                }
                // LINUX-GAP: NARF has no ACPI hot-removal, so no scan
                // handler enables hotplug and no driver binds: -ENODEV, as
                // Linux answers for such a device.
                Err(FsError::NoDevice)
            }),
        );
    }
    if dev.power_manageable {
        let handle = dev.handle.clone().unwrap_or_default();
        // LINUX-GAP: NARF initialises a device's ACPI power state when its
        // driver first uses device PM, not at enumeration; until then the
        // state is unknown.
        kobject_add_attr(node, "power_state", move || {
            let hook = *POWER_STATE.lock();
            let state = hook.and_then(|h| h(&handle)).unwrap_or(0xff);
            format!("{}\n", acpi_power_state_string(state))
        });
    }
    // LINUX-GAP: real_power_state (acpi_device_get_power) runs `_PSC` and
    // the power resources' `_STA` on every read; NARF does not run AML
    // from a sysfs read, so the file is absent.
    // __acpi_device_uevent_modalias: MODALIAS= for a device with IDs.
    let uevent = if dev.ids.is_empty() {
        String::new()
    } else {
        format!("MODALIAS={}\n", uevent_value(&dev.modalias))
    };
    kobject_add_uevent_attr(node, uevent);
}

fn same(weak: &TcbWeak<Kobject>, dev: &Kobject) -> bool {
    core::ptr::eq(weak.as_ptr(), dev)
}

pub(super) fn bind_in(slot: &Slot, dev: &TcbArc<Kobject>, handle: &str) -> Result<(), FsError> {
    let mut stale: Vec<(TcbArc<Kobject>, String)> = Vec::new();
    let (acpi_node, link) = {
        let mut guard = slot.lock();
        let reg = guard.as_mut().ok_or(FsError::NoDevice)?;
        let idx = index_of(reg, handle).ok_or(FsError::NoDevice)?;
        let acpi_node = reg.nodes.get(idx).cloned().ok_or(FsError::NoDevice)?;
        // ACPI_COMPANION(dev): already bound here, or elsewhere (-EEXIST).
        for (i, list) in reg.physical.iter().enumerate() {
            if list.iter().any(|pn| same(&pn.dev, dev)) {
                return if i == idx {
                    Ok(())
                } else {
                    Err(FsError::AlreadyExists)
                };
            }
        }
        // A physical device dropped without acpi_unbind_one frees its id.
        let list = &mut reg.physical[idx];
        list.retain(|pn| {
            let live = pn.dev.strong_count() > 0;
            if !live {
                stale.push((acpi_node.clone(), physnode_link_name(pn.node_id)));
            }
            live
        });
        let mut node_id = 0;
        let mut at = 0;
        for pn in list.iter() {
            if pn.node_id == node_id {
                node_id += 1;
                at += 1;
            }
        }
        list.insert(
            at,
            PhysicalNode {
                node_id,
                dev: TcbArc::downgrade(dev),
            },
        );
        (acpi_node, physnode_link_name(node_id))
    };
    for (node, name) in stale {
        node.remove_symlink(&name);
    }
    acpi_node.add_symlink(link, rel_link(&acpi_node.path(), &dev.path()));
    dev.add_symlink("firmware_node", rel_link(&dev.path(), &acpi_node.path()));
    Ok(())
}

pub(super) fn unbind_in(slot: &Slot, dev: &Kobject) {
    let removed = {
        let mut guard = slot.lock();
        guard.as_mut().and_then(|reg| {
            reg.physical.iter_mut().enumerate().find_map(|(i, list)| {
                let at = list.iter().position(|pn| same(&pn.dev, dev))?;
                let pn = list.remove(at);
                Some((reg.nodes.get(i).cloned()?, physnode_link_name(pn.node_id)))
            })
        })
    };
    if let Some((acpi_node, link)) = removed {
        acpi_node.remove_symlink(&link);
        dev.remove_symlink("firmware_node");
    }
}

pub(super) fn companion_in(slot: &Slot, dev: &Kobject) -> Option<String> {
    let guard = slot.lock();
    let reg = guard.as_ref()?;
    let idx = reg
        .physical
        .iter()
        .position(|list| list.iter().any(|pn| same(&pn.dev, dev)))?;
    reg.devices.get(idx)?.handle.clone()
}

pub(super) fn primary_in(slot: &Slot, handle: &str) -> Option<TcbArc<Kobject>> {
    let guard = slot.lock();
    let reg = guard.as_ref()?;
    let idx = index_of(reg, handle)?;
    reg.physical[idx].iter().find_map(|pn| pn.dev.upgrade())
}

#[cfg(feature = "kernel-test")]
#[path = "acpi_bus_tests.rs"]
mod tests;
