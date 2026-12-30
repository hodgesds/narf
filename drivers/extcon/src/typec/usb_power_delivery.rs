// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Power Delivery objects: `/sys/class/usb_power_delivery`.
//!
//! ```text
//! /sys/devices/virtual/usb_power_delivery/pd<N>/        no parent
//! /sys/devices/virtual/typec/port<N>/port<N>-partner/pd<N>/
//!     pd<N>/{revision,version}
//!     pd<N>/source-capabilities/<n>:<type>/<attrs>
//!     pd<N>/sink-capabilities/<n>:<type>/<attrs>
//! /sys/class/usb_power_delivery/pd<N>
//! port<N>/usb_power_delivery, port<N>-partner/usb_power_delivery -> pd<N>
//! ```
//!
//! A `pd<N>` object takes the lowest free number. Its parent is a class
//! device (the partner), so it sits right under it. Without a parent it
//! sits under the virtual devices tree. Its uevent is
//! `DEVTYPE=usb_power_delivery`, announced with `KOBJ_ADD` / `KOBJ_REMOVE`.
//! `version` shows only when it is not 0.
//!
//! A capabilities directory holds one directory per PDO, named
//! `<position>:<type>` from 1. Types are `fixed_supply`, `battery`,
//! `variable_supply`, `programmable_supply` (PPS) and
//! `spr_adjustable_voltage_supply`. Other APDO types are skipped, as Linux
//! skips them. Up to 7 PDOs are registered, stopping at a 0 PDO. These
//! directories have neither class nor bus, so their `uevent` is empty and
//! they send no uevents (`dev_uevent_filter`).
//!
//! Linux ref: `drivers/usb/typec/pd.c` (the attribute groups and their
//! `_show`s, `fixed_attr_is_visible`, `add_pdo`,
//! `usb_power_delivery_register_capabilities`, `_unregister_capabilities`,
//! `pd_attr_is_visible`, `usb_power_delivery_register`, `_unregister`,
//! `_link_device`, `_unlink_device`, `usb_power_delivery_init`), the PDO
//! fields of `include/linux/usb/pd.h`, and `drivers/usb/typec/class.c`
//! (`typec_partner_usb_power_delivery_register`,
//! `typec_partner_set_usb_power_delivery`,
//! `typec_port_set_usb_power_delivery`, `typec_unregister_port`).
//!
//! LINUX-GAP: a port driver's own `pd<N>` sits under the virtual devices
//! tree. Linux puts it in a `usb_power_delivery/` directory of the port
//! controller device, which NARF does not publish (see [`super::devices`]).
//! No port driver offers `pd_get` / `pd_set`, so the port has no
//! `select_usb_power_delivery`, as in Linux without them.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_filesystem::sysfs::{
    class_register, get_or_create_child, get_root, kobject_add_attr, kobject_add_uevent_attr,
    kobject_add_writable_attr, kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_lib::errno::{EEXIST, ENODEV};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::SharedRegistryLock;

use super::devices::TypecRole;
use super::TypecConnector;
use crate::fwnode::relative_link;
use narf_lib::tcb_arena::TcbArc;

/// `PDO_MAX_OBJECTS`.
pub const PDO_MAX_OBJECTS: usize = 7;

/// `struct usb_power_delivery_desc`: the PD revision and version, BCD
/// (`0x0300` is 3.0).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UsbPowerDeliveryDesc {
    pub revision: u16,
    pub version: u16,
}

/// `struct usb_power_delivery`.
pub struct UsbPowerDelivery {
    id: u32,
    desc: UsbPowerDeliveryDesc,
    container: TcbArc<Kobject>,
    node: TcbArc<Kobject>,
    registered: AtomicBool,
}

impl fmt::Debug for UsbPowerDelivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsbPowerDelivery")
            .field("id", &self.id)
            .field("desc", &self.desc)
            .finish_non_exhaustive()
    }
}

impl UsbPowerDelivery {
    /// The device name, `pd<N>`.
    pub fn name(&self) -> String {
        format!("pd{}", self.id)
    }
    pub fn desc(&self) -> UsbPowerDeliveryDesc {
        self.desc
    }
    /// The object's sysfs node.
    pub fn kobject(&self) -> &TcbArc<Kobject> {
        &self.node
    }
    /// Registered and not yet unregistered.
    pub fn is_registered(&self) -> bool {
        self.registered.load(Ordering::Acquire)
    }
}

/// `struct usb_power_delivery_capabilities`.
pub struct UsbPowerDeliveryCapabilities {
    pd: Arc<UsbPowerDelivery>,
    role: TypecRole,
    node: TcbArc<Kobject>,
}

impl fmt::Debug for UsbPowerDeliveryCapabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsbPowerDeliveryCapabilities")
            .field("pd", &self.pd.id)
            .field("role", &self.role)
            .finish()
    }
}

impl UsbPowerDeliveryCapabilities {
    pub fn role(&self) -> TypecRole {
        self.role
    }
    /// The capabilities' sysfs node.
    pub fn kobject(&self) -> &TcbArc<Kobject> {
        &self.node
    }
}

/// `pd_ida`: the numbers in use.
static PD_IDA: SharedRegistryLock<Vec<u32>> = SharedRegistryLock::new(Vec::new());
/// The registered objects, for a test reset.
static PDS: SharedRegistryLock<Vec<Weak<UsbPowerDelivery>>> = SharedRegistryLock::new(Vec::new());

/// `/sys/class/usb_power_delivery`.
fn class_dir() -> TcbArc<Kobject> {
    class_register("usb_power_delivery")
}

fn virtual_container() -> TcbArc<Kobject> {
    let devices = get_or_create_child(&get_root(), "devices");
    let virt = get_or_create_child(&devices, "virtual");
    get_or_create_child(&virt, "usb_power_delivery")
}

/// `usb_power_delivery_init`: the class.
pub fn usb_power_delivery_init() {
    let _ = class_dir();
}

/// `"%u.%u\n"` of a BCD revision's major and minor digits
/// (`revision_show`, `version_show`).
pub fn pd_revision_show(rev: u16) -> String {
    format!("{}.{}\n", (rev >> 8) & 0xff, (rev >> 4) & 0xf)
}

/// `usb_power_delivery_register`: `pd<N>` under `parent`, a class
/// device's node (the partner), or under the virtual devices tree.
pub fn usb_power_delivery_register(
    parent: Option<&TcbArc<Kobject>>,
    desc: UsbPowerDeliveryDesc,
) -> Arc<UsbPowerDelivery> {
    let _shared = SharedAllocScope::enter();
    let id = {
        let mut ida = PD_IDA.lock();
        let id = (0..).find(|i| !ida.contains(i)).unwrap_or(0);
        ida.push(id);
        id
    };
    let container = parent.cloned().unwrap_or_else(virtual_container);
    let name = format!("pd{id}");
    container.remove_child(&name);
    let node = Kobject::new_child(container.clone(), name.as_str());
    let pd = Arc::new(UsbPowerDelivery {
        id,
        desc,
        container,
        node: node.clone(),
        registered: AtomicBool::new(true),
    });
    {
        let mut pds = PDS.lock();
        pds.retain(|p| p.strong_count() > 0);
        pds.push(Arc::downgrade(&pd));
    }
    // device_add: uevent, class links, then the pd_type group.
    kobject_add_uevent_attr(&node, String::from("DEVTYPE=usb_power_delivery\n"));
    let class = class_dir();
    node.add_symlink("subsystem", relative_link(&node, &class));
    if let Some(p) = parent {
        node.add_symlink("device", relative_link(&node, p));
    }
    class.add_symlink(name, relative_link(&class, &node));
    kobject_add_attr(&node, "revision", move || pd_revision_show(desc.revision));
    // pd_attr_is_visible: no version, no file.
    if desc.version != 0 {
        kobject_add_attr(&node, "version", move || pd_revision_show(desc.version));
    }
    kobject_emit_uevent(&node, UeventAction::Add);
    pd
}

/// `usb_power_delivery_unregister`: `KOBJ_REMOVE`, the class link, the
/// node with its capabilities; the number is free again.
pub fn usb_power_delivery_unregister(pd: &UsbPowerDelivery) {
    if !pd.registered.swap(false, Ordering::AcqRel) {
        return;
    }
    kobject_emit_uevent(&pd.node, UeventAction::Remove);
    class_dir().remove_symlink(&pd.name());
    pd.container.remove_child(pd.node.name());
    PD_IDA.lock().retain(|i| *i != pd.id);
}

/// `cap_name`.
fn cap_name(role: TypecRole) -> &'static str {
    match role {
        TypecRole::Sink => "sink-capabilities",
        TypecRole::Source => "source-capabilities",
    }
}

/// A device with no class or bus: an empty `uevent` that sends nothing
/// when written (`dev_uevent_filter`).
fn plain_device(parent: &TcbArc<Kobject>, name: &str) -> TcbArc<Kobject> {
    let node = Kobject::new_child(parent.clone(), name);
    kobject_add_writable_attr(&node, "uevent", String::new, |_| Ok(()));
    node
}

/// `usb_power_delivery_register_capabilities`: the role's directory under
/// `pd` and its PDOs (up to [`PDO_MAX_OBJECTS`], ending at a 0 PDO).
/// `-EEXIST` when the role is registered already; `-ENODEV` on an
/// unregistered `pd`.
pub fn usb_power_delivery_register_capabilities(
    pd: &Arc<UsbPowerDelivery>,
    role: TypecRole,
    pdos: &[u32],
) -> Result<Arc<UsbPowerDeliveryCapabilities>, i64> {
    let _shared = SharedAllocScope::enter();
    if !pd.registered.load(Ordering::Acquire) {
        return Err(ENODEV);
    }
    if pd.node.get_child(cap_name(role)).is_some() {
        return Err(EEXIST);
    }
    let node = plain_device(&pd.node, cap_name(role));
    for (position, &pdo) in pdos
        .iter()
        .take(PDO_MAX_OBJECTS)
        .take_while(|p| **p != 0)
        .enumerate()
    {
        add_pdo(&node, role, pdo, position);
    }
    Ok(Arc::new(UsbPowerDeliveryCapabilities {
        pd: pd.clone(),
        role,
        node,
    }))
}

/// `usb_power_delivery_unregister_capabilities`: the PDOs, then the role's
/// directory.
pub fn usb_power_delivery_unregister_capabilities(cap: &UsbPowerDeliveryCapabilities) {
    cap.pd.node.remove_child(cap.node.name());
}

/// `usb_power_delivery_link_device`: `dev`'s `usb_power_delivery` link.
pub fn usb_power_delivery_link_device(pd: &UsbPowerDelivery, dev: &Kobject) {
    dev.add_symlink("usb_power_delivery", relative_link(dev, &pd.node));
}

/// `usb_power_delivery_unlink_device`.
pub fn usb_power_delivery_unlink_device(dev: &Kobject) {
    dev.remove_symlink("usb_power_delivery");
}

// ── PDOs ──────────────────────────────────────────────────────────────

/// `PDO_TYPE_FIXED`, `_BATT`, `_VAR`, `_APDO` (bits 31:30).
const PDO_TYPE_FIXED: u32 = 0;
const PDO_TYPE_BATT: u32 = 1;
const PDO_TYPE_VAR: u32 = 2;
/// `APDO_TYPE_PPS`, `APDO_TYPE_SPR_AVS` (bits 29:28).
const APDO_TYPE_PPS: u32 = 0;
const APDO_TYPE_SPR_AVS: u32 = 2;

const PDO_FIXED_DUAL_ROLE: u32 = 1 << 29;
const PDO_FIXED_SUSPEND: u32 = 1 << 28;
const PDO_FIXED_HIGHER_CAP: u32 = 1 << 28;
const PDO_FIXED_EXTPOWER: u32 = 1 << 27;
const PDO_FIXED_USB_COMM: u32 = 1 << 26;
const PDO_FIXED_DATA_SWAP: u32 = 1 << 25;
const PDO_FIXED_UNCHUNK_EXT: u32 = 1 << 24;
/// `pps_power_limited_show`'s bit.
const PDO_PPS_POWER_LIMITED: u32 = 1 << 27;

const fn pdo_type(pdo: u32) -> u32 {
    (pdo >> 30) & 3
}
const fn pdo_apdo_type(pdo: u32) -> u32 {
    (pdo >> 28) & 3
}
/// `pdo_fixed_voltage`: 50 mV units.
const fn pdo_fixed_voltage(pdo: u32) -> u32 {
    ((pdo >> 10) & 0x3ff) * 50
}
/// `pdo_min_voltage`, `pdo_max_voltage` (variable and battery): 50 mV.
const fn pdo_min_voltage(pdo: u32) -> u32 {
    ((pdo >> 10) & 0x3ff) * 50
}
const fn pdo_max_voltage(pdo: u32) -> u32 {
    ((pdo >> 20) & 0x3ff) * 50
}
/// `pdo_max_current`: 10 mA units.
const fn pdo_max_current(pdo: u32) -> u32 {
    (pdo & 0x3ff) * 10
}
/// `pdo_max_power`: 250 mW units.
const fn pdo_max_power(pdo: u32) -> u32 {
    (pdo & 0x3ff) * 250
}
/// `pdo_pps_apdo_min_voltage`, `_max_voltage` (100 mV), `_max_current`
/// (50 mA).
const fn pdo_pps_apdo_min_voltage(pdo: u32) -> u32 {
    ((pdo >> 8) & 0xff) * 100
}
const fn pdo_pps_apdo_max_voltage(pdo: u32) -> u32 {
    ((pdo >> 17) & 0xff) * 100
}
const fn pdo_pps_apdo_max_current(pdo: u32) -> u32 {
    (pdo & 0x7f) * 50
}
/// `pdo_spr_avs_apdo_*`: the 9–15 V and 15–20 V currents (10 mA), the
/// source's peak current field.
const fn pdo_spr_avs_9v_to_15v_max_current(pdo: u32) -> u32 {
    ((pdo >> 10) & 0x3ff) * 10
}
const fn pdo_spr_avs_15v_to_20v_max_current(pdo: u32) -> u32 {
    (pdo & 0x3ff) * 10
}
const fn pdo_spr_avs_src_peak_current(pdo: u32) -> u32 {
    (pdo >> 26) & 3
}

fn flag(pdo: u32, bit: u32) -> String {
    format!("{}\n", u32::from(pdo & bit != 0))
}
fn millivolts(v: u32) -> String {
    format!("{v}mV\n")
}
fn milliamps(v: u32) -> String {
    format!("{v}mA\n")
}
fn milliwatts(v: u32) -> String {
    format!("{v}mW\n")
}

/// One PDO attribute: its name and `_show`.
pub type PdoAttr = (&'static str, fn(u32) -> String);

const SOURCE_FIXED: &[PdoAttr] = &[
    ("dual_role_power", |p| flag(p, PDO_FIXED_DUAL_ROLE)),
    ("usb_suspend_supported", |p| flag(p, PDO_FIXED_SUSPEND)),
    ("unconstrained_power", |p| flag(p, PDO_FIXED_EXTPOWER)),
    ("usb_communication_capable", |p| flag(p, PDO_FIXED_USB_COMM)),
    ("dual_role_data", |p| flag(p, PDO_FIXED_DATA_SWAP)),
    ("unchunked_extended_messages_supported", |p| {
        flag(p, PDO_FIXED_UNCHUNK_EXT)
    }),
    ("peak_current", |p| format!("{}\n", (p >> 20) & 3)),
    ("voltage", |p| millivolts(pdo_fixed_voltage(p))),
    ("maximum_current", |p| milliamps(pdo_max_current(p))),
];

const SINK_FIXED: &[PdoAttr] = &[
    ("dual_role_power", |p| flag(p, PDO_FIXED_DUAL_ROLE)),
    ("higher_capability", |p| flag(p, PDO_FIXED_HIGHER_CAP)),
    ("unconstrained_power", |p| flag(p, PDO_FIXED_EXTPOWER)),
    ("usb_communication_capable", |p| flag(p, PDO_FIXED_USB_COMM)),
    ("dual_role_data", |p| flag(p, PDO_FIXED_DATA_SWAP)),
    ("unchunked_extended_messages_supported", |p| {
        flag(p, PDO_FIXED_UNCHUNK_EXT)
    }),
    ("fast_role_swap_current", |p| format!("{}\n", (p >> 23) & 3)),
    ("voltage", |p| millivolts(pdo_fixed_voltage(p))),
    ("operational_current", |p| milliamps(pdo_max_current(p))),
];

/// `fixed_attr_is_visible`: past the first PDO only these show.
const FIXED_AFTER_FIRST: &[&str] = &[
    "peak_current",
    "voltage",
    "maximum_current",
    "operational_current",
];

const SOURCE_VARIABLE: &[PdoAttr] = &[
    ("maximum_voltage", |p| millivolts(pdo_max_voltage(p))),
    ("minimum_voltage", |p| millivolts(pdo_min_voltage(p))),
    ("maximum_current", |p| milliamps(pdo_max_current(p))),
];

const SINK_VARIABLE: &[PdoAttr] = &[
    ("maximum_voltage", |p| millivolts(pdo_max_voltage(p))),
    ("minimum_voltage", |p| millivolts(pdo_min_voltage(p))),
    ("operational_current", |p| milliamps(pdo_max_current(p))),
];

const SOURCE_BATTERY: &[PdoAttr] = &[
    ("maximum_voltage", |p| millivolts(pdo_max_voltage(p))),
    ("minimum_voltage", |p| millivolts(pdo_min_voltage(p))),
    ("maximum_power", |p| milliwatts(pdo_max_power(p))),
];

const SINK_BATTERY: &[PdoAttr] = &[
    ("maximum_voltage", |p| millivolts(pdo_max_voltage(p))),
    ("minimum_voltage", |p| millivolts(pdo_min_voltage(p))),
    ("operational_power", |p| milliwatts(pdo_max_power(p))),
];

const SOURCE_PPS: &[PdoAttr] = &[
    ("pps_power_limited", |p| flag(p, PDO_PPS_POWER_LIMITED)),
    ("maximum_voltage", |p| {
        millivolts(pdo_pps_apdo_max_voltage(p))
    }),
    ("minimum_voltage", |p| {
        millivolts(pdo_pps_apdo_min_voltage(p))
    }),
    ("maximum_current", |p| {
        milliamps(pdo_pps_apdo_max_current(p))
    }),
];

const SINK_PPS: &[PdoAttr] = &[
    ("maximum_voltage", |p| {
        millivolts(pdo_pps_apdo_max_voltage(p))
    }),
    ("minimum_voltage", |p| {
        millivolts(pdo_pps_apdo_min_voltage(p))
    }),
    ("maximum_current", |p| {
        milliamps(pdo_pps_apdo_max_current(p))
    }),
];

const SOURCE_SPR_AVS: &[PdoAttr] = &[
    ("maximum_current_9V_to_15V", |p| {
        milliamps(pdo_spr_avs_9v_to_15v_max_current(p))
    }),
    ("maximum_current_15V_to_20V", |p| {
        milliamps(pdo_spr_avs_15v_to_20v_max_current(p))
    }),
    ("peak_current", |p| {
        format!("{}\n", pdo_spr_avs_src_peak_current(p))
    }),
];

const SINK_SPR_AVS: &[PdoAttr] = &[
    ("maximum_current_9V_to_15V", |p| {
        milliamps(pdo_spr_avs_9v_to_15v_max_current(p))
    }),
    ("maximum_current_15V_to_20V", |p| {
        milliamps(pdo_spr_avs_15v_to_20v_max_current(p))
    }),
];

/// The supply name and attribute group of `pdo` for `role`
/// (`supply_name`, `apdo_supply_name`, `source_type`, `sink_type`,
/// `source_apdo_type`, `sink_apdo_type`); `None` for an APDO type Linux
/// does not register.
pub fn pdo_kind(role: TypecRole, pdo: u32) -> Option<(&'static str, &'static [PdoAttr])> {
    let source = role == TypecRole::Source;
    let pick = |src: &'static [PdoAttr], snk: &'static [PdoAttr]| if source { src } else { snk };
    Some(match pdo_type(pdo) {
        PDO_TYPE_FIXED => ("fixed_supply", pick(SOURCE_FIXED, SINK_FIXED)),
        PDO_TYPE_BATT => ("battery", pick(SOURCE_BATTERY, SINK_BATTERY)),
        PDO_TYPE_VAR => ("variable_supply", pick(SOURCE_VARIABLE, SINK_VARIABLE)),
        _ => match pdo_apdo_type(pdo) {
            APDO_TYPE_PPS => ("programmable_supply", pick(SOURCE_PPS, SINK_PPS)),
            APDO_TYPE_SPR_AVS => (
                "spr_adjustable_voltage_supply",
                pick(SOURCE_SPR_AVS, SINK_SPR_AVS),
            ),
            _ => return None,
        },
    })
}

/// `add_pdo`: `<position + 1>:<name>` with the type's visible attributes.
fn add_pdo(cap: &TcbArc<Kobject>, role: TypecRole, pdo: u32, position: usize) {
    let Some((name, attrs)) = pdo_kind(role, pdo) else {
        // "Unknown APDO type" (dev_warn): skipped.
        return;
    };
    let node = plain_device(cap, &format!("{}:{name}", position + 1));
    let fixed = pdo_type(pdo) == PDO_TYPE_FIXED;
    for &(attr, show) in attrs {
        if fixed && position != 0 && !FIXED_AFTER_FIRST.contains(&attr) {
            continue;
        }
        kobject_add_attr(&node, attr, move || show(pdo));
    }
}

// ── The Type-C class's links ──────────────────────────────────────────

/// The PD objects a port and its partner link to (`typec_port.pd`,
/// `typec_partner.pd`).
#[derive(Debug, Default)]
pub(crate) struct PdLinks {
    port: Option<Arc<UsbPowerDelivery>>,
    partner: Option<Arc<UsbPowerDelivery>>,
}

fn same(a: Option<&Arc<UsbPowerDelivery>>, b: Option<&Arc<UsbPowerDelivery>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

/// `typec_port_set_usb_power_delivery`: link the port to `pd`, or unlink
/// it (`None`). A port not yet published links when it is.
pub fn typec_port_set_usb_power_delivery(
    conn: &TypecConnector,
    pd: Option<&Arc<UsbPowerDelivery>>,
) -> Result<(), i64> {
    let node = {
        let mut g = conn.inner.lock();
        if same(g.pd.port.as_ref(), pd) {
            return Ok(());
        }
        g.pd.port = pd.cloned();
        g.class.port_node()
    };
    if let Some(node) = node {
        match pd {
            Some(pd) => usb_power_delivery_link_device(pd, &node),
            None => usb_power_delivery_unlink_device(&node),
        }
    }
    Ok(())
}

/// `typec_partner_set_usb_power_delivery`: link the partner to `pd`, or
/// unlink it (`None`). Nothing without a partner.
pub fn typec_partner_set_usb_power_delivery(
    conn: &TypecConnector,
    pd: Option<&Arc<UsbPowerDelivery>>,
) -> Result<(), i64> {
    let node = {
        let mut g = conn.inner.lock();
        if !g.class.has_partner() || same(g.pd.partner.as_ref(), pd) {
            return Ok(());
        }
        g.pd.partner = pd.cloned();
        g.class.partner_node()
    };
    if let Some(node) = node {
        match pd {
            Some(pd) => usb_power_delivery_link_device(pd, &node),
            None => usb_power_delivery_unlink_device(&node),
        }
    }
    Ok(())
}

/// `typec_partner_usb_power_delivery_register`: a `pd<N>` with the
/// partner as its parent; `-ENODEV` without a published partner.
pub fn typec_partner_usb_power_delivery_register(
    conn: &TypecConnector,
    desc: UsbPowerDeliveryDesc,
) -> Result<Arc<UsbPowerDelivery>, i64> {
    let parent = conn.inner.lock().class.partner_node().ok_or(ENODEV)?;
    Ok(usb_power_delivery_register(Some(&parent), desc))
}

/// The port's PD object, if linked.
pub fn typec_port_usb_power_delivery(conn: &TypecConnector) -> Option<Arc<UsbPowerDelivery>> {
    conn.inner.lock().pd.port.clone()
}

/// The partner's PD object, if linked.
pub fn typec_partner_usb_power_delivery(conn: &TypecConnector) -> Option<Arc<UsbPowerDelivery>> {
    conn.inner.lock().pd.partner.clone()
}

/// The port node was (re)published: its link again.
pub(crate) fn port_published(conn: &TypecConnector, node: &Kobject) {
    let pd = conn.inner.lock().pd.port.clone();
    if let Some(pd) = pd {
        usb_power_delivery_link_device(&pd, node);
    }
}

/// The partner node was (re)published: its link again.
pub(crate) fn partner_published(conn: &TypecConnector, node: &Kobject) {
    let pd = conn.inner.lock().pd.partner.clone();
    if let Some(pd) = pd {
        usb_power_delivery_link_device(&pd, node);
    }
}

/// The partner goes: it no longer links to anything.
pub(crate) fn partner_unregistered(conn: &TypecConnector) {
    conn.inner.lock().pd.partner = None;
}

/// Unregister every object still registered and free every number (a
/// test reset of the class); later unregistrations of them do nothing.
pub fn __reset_for_test() {
    let pds = core::mem::take(&mut *PDS.lock());
    for pd in pds.iter().filter_map(Weak::upgrade) {
        usb_power_delivery_unregister(&pd);
    }
    PD_IDA.lock().clear();
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "usb_power_delivery_tests.rs"]
mod tests;
