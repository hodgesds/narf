// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Type-C class devices: the port, and the partner, cable and cable plugs
//! port drivers register on it as they come and go.
//!
//! ```text
//! /sys/devices/virtual/typec/port<N>/                    typec_port
//! /sys/devices/virtual/typec/port<N>/port<N>-partner/    typec_partner
//! /sys/devices/virtual/typec/port<N>/port<N>-cable/      typec_cable
//!     port<N>-cable/port<N>-plug<M>/                     typec_plug
//! /sys/class/typec/{port<N>,port<N>-partner,port<N>-cable,port<N>-plug<M>}
//! ```
//!
//! Each device is announced with `KOBJ_ADD` once its attributes and links
//! exist and with `KOBJ_REMOVE` before it goes; state changes send
//! `KOBJ_CHANGE` after notifying pollers of the attribute, as the Linux
//! setters do. Port numbers come from the lowest free index
//! (`typec_index_ida`).
//!
//! Linux ref: `drivers/usb/typec/class.c` (`typec_register_port`,
//! `typec_register_partner`, `typec_register_cable`, `typec_register_plug`,
//! `typec_unregister_*`, `typec_attr_is_visible`,
//! `typec_partner_attr_is_visible`, `typec_plug_attr_is_visible`,
//! `typec_uevent`, `typec_set_pwr_role`, `typec_set_vconn_role`,
//! `typec_set_pwr_opmode`, `typec_set_orientation`,
//! `typec_partner_set_num_altmodes`, `typec_partner_set_pd_revision`,
//! `typec_plug_set_num_altmodes`) and `drivers/base/core.c`
//! (`get_device_parent`, `device_add_class_symlinks`, `dev_uevent`).
//!
//! The writable role attributes follow `typec_attr_is_visible`: `power_role`
//! needs `pr_set`, `vconn_source` `vconn_set`, `preferred_role` `try_role`
//! (read-only without it), and `port_type` is hidden without
//! `port_type_set`. No NARF port driver offers `vconn_set`,
//! `port_type_set` or `try_role` yet.
//!
//! LINUX-GAP: ports sit under `/sys/devices/virtual/typec`. On Linux their
//! parent is the port controller (the UCSI ACPI platform device, the
//! TCPC's I2C client), which NARF does not publish in sysfs; a caller that
//! has the parent's node passes it to [`typec_register_port`].
//! LINUX-GAP: no `power/` group on these devices, no partner `identity/`
//! (Discover Identity on SOP is not read into the class), no
//! `physical_location` / USB port links (the Type-C port mapper).
//!
//! The port's and partner's `usb_power_delivery` links to their PD objects
//! are kept by [`super::usb_power_delivery`].
//!
//! Alternate-mode devices (`port<N>.<M>`, `port<N>-partner.<M>`,
//! `port<N>-plug<P>.<M>`) are published under these nodes by
//! [`super::altmodes`].

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;

use narf_filesystem::sysfs::{
    class_register, get_or_create_child, get_root, kobject_add_attr, kobject_add_uevent_attr,
    kobject_add_writable_attr, kobject_emit_uevent, kobject_notify, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_lib::errno::{EEXIST, EINVAL, EIO, ENODEV, EOPNOTSUPP};
use narf_lib::shared_alloc::SharedAllocScope;

use super::altmodes::AltmodeParent;
use super::{ConnectorState, Orientation, PortDataCaps, TypecConnector, TypecDataRole};
use crate::fwnode::{relative_link, software_node_notify, software_node_notify_remove};
use crate::usb_role::sysfs::store_error;
use crate::usb_role::{kstrtobool, sysfs_streq};
use narf_lib::tcb_arena::TcbArc;

// ── Capability and state types ────────────────────────────────────────

/// `enum typec_port_type`: the power roles a port supports.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortType {
    /// `TYPEC_PORT_SRC`.
    Src = 0,
    /// `TYPEC_PORT_SNK`.
    Snk = 1,
    /// `TYPEC_PORT_DRP`.
    Drp = 2,
}

/// `enum typec_role`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TypecRole {
    Sink,
    Source,
}

/// A port-driver role operation in progress (`typec_operations`): the
/// swap may sleep, so the class awaits it with no locks held, as for
/// `dr_set`. Errors are positive Linux errnos.
pub type RoleOpFuture = Pin<Box<dyn Future<Output = Result<(), i64>> + Send + 'static>>;
/// `typec_operations.pr_set`.
pub type PowerRoleSetFn = Arc<dyn Fn(TypecRole) -> RoleOpFuture + Send + Sync>;
/// `typec_operations.vconn_set`.
pub type VconnSetFn = Arc<dyn Fn(TypecRole) -> RoleOpFuture + Send + Sync>;
/// `typec_operations.port_type_set`.
pub type PortTypeSetFn = Arc<dyn Fn(PortType) -> RoleOpFuture + Send + Sync>;
/// `typec_operations.try_role`; `None` clears the preference
/// (`TYPEC_NO_PREFERRED_ROLE`).
pub type TryRoleFn = Arc<dyn Fn(Option<TypecRole>) -> RoleOpFuture + Send + Sync>;

/// `enum typec_pwr_opmode`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PwrOpMode {
    /// `TYPEC_PWR_MODE_USB`: USB default current.
    Usb,
    /// `TYPEC_PWR_MODE_1_5A`.
    Current1A5,
    /// `TYPEC_PWR_MODE_3_0A`.
    Current3A0,
    /// `TYPEC_PWR_MODE_PD`: an explicit USB PD contract.
    Pd,
}

/// `enum typec_accessory`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Accessory {
    None,
    Audio,
    Debug,
}

/// `enum typec_plug_type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PlugType {
    None,
    TypeA,
    TypeB,
    TypeC,
    Captive,
}

/// `USB_CAPABILITY_USB2` / `_USB3` / `_USB4` (`typec_capability.usb_capability`).
pub const USB_CAPABILITY_USB2: u8 = 1 << 0;
pub const USB_CAPABILITY_USB3: u8 = 1 << 1;
pub const USB_CAPABILITY_USB4: u8 = 1 << 2;

/// `TYPEC_MAX_ACCESSORY`.
pub const TYPEC_MAX_ACCESSORY: usize = 3;

/// `struct typec_capability`: what the port driver registers the port
/// with. No NARF port has a preferred role (`TYPEC_NO_PREFERRED_ROLE`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypecCapability {
    pub port_type: PortType,
    pub data: PortDataCaps,
    /// Type-C specification release, BCD (`0x0120` = 1.2).
    pub revision: u16,
    /// USB PD specification release, BCD (`0x0300` = 3.0).
    pub pd_revision: u16,
    /// At most [`TYPEC_MAX_ACCESSORY`] supported accessory modes.
    pub accessory: Vec<Accessory>,
    pub orientation_aware: bool,
    /// `USB_CAPABILITY_*` bits.
    pub usb_capability: u8,
}

impl Default for TypecCapability {
    /// A dual-role port that declares nothing else.
    fn default() -> Self {
        Self {
            port_type: PortType::Drp,
            data: PortDataCaps::Drd,
            revision: 0,
            pd_revision: 0,
            accessory: Vec::new(),
            orientation_aware: false,
            usb_capability: 0,
        }
    }
}

impl TypecCapability {
    /// `typec_register_port`'s initial power role: a source port sources,
    /// any other port starts as a sink (no preferred role).
    pub fn initial_pwr_role(&self) -> TypecRole {
        match self.port_type {
            PortType::Src => TypecRole::Source,
            PortType::Snk | PortType::Drp => TypecRole::Sink,
        }
    }

    /// `typec_register_port`'s initial VCONN role: a source port supplies
    /// VCONN, any other starts without it.
    pub fn initial_vconn_role(&self) -> TypecRole {
        self.initial_pwr_role()
    }

    /// `typec_port.usb_mode` at registration: the highest supported mode,
    /// as an index into [`USB_MODES`]; 0 (`none`) without USB capability.
    pub fn usb_mode(&self) -> usize {
        (1..=3)
            .rev()
            .find(|i| self.usb_capability & (1 << (i - 1)) != 0)
            .unwrap_or(0)
    }
}

/// `struct usb_pd_identity`: the Discover Identity response VDOs.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PdIdentity {
    pub id_header: u32,
    pub cert_stat: u32,
    pub product: u32,
    /// Product type VDOs 1–3.
    pub vdo: [u32; 3],
}

/// `struct typec_partner_desc`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TypecPartnerDesc {
    pub usb_pd: bool,
    pub accessory: Accessory,
    /// BCD; 0 when unknown.
    pub pd_revision: u16,
}

/// `struct typec_cable_desc`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TypecCableDesc {
    pub plug_type: PlugType,
    pub active: bool,
    /// BCD; 0 when unknown.
    pub pd_revision: u16,
    /// Present when the port driver read the cable's identity; the cable
    /// then has an `identity/` directory.
    pub identity: Option<PdIdentity>,
}

/// The class devices of one port: its number, sysfs node, and the
/// partner, cable and plugs registered on it. The descriptions outlive the
/// nodes so a re-populated sysfs tree gets the same devices back.
#[derive(Debug, Default)]
pub(crate) struct PortClass {
    pub(crate) id: Option<u32>,
    parent: Option<TcbArc<Kobject>>,
    node: Option<TcbArc<Kobject>>,
    partner: Option<PartnerState>,
    cable: Option<CableState>,
}

impl PortClass {
    /// The port's node, while published.
    pub(crate) fn port_node(&self) -> Option<TcbArc<Kobject>> {
        self.node.clone()
    }
    pub(crate) fn has_partner(&self) -> bool {
        self.partner.is_some()
    }
    /// The partner's node, while published.
    pub(crate) fn partner_node(&self) -> Option<TcbArc<Kobject>> {
        self.partner.as_ref().and_then(|p| p.node.clone())
    }
}

#[derive(Debug)]
struct PartnerState {
    desc: TypecPartnerDesc,
    /// `typec_partner.num_altmodes`; negative until the driver sets it.
    num_altmodes: i32,
    node: Option<TcbArc<Kobject>>,
}

#[derive(Debug)]
struct CableState {
    desc: TypecCableDesc,
    node: Option<TcbArc<Kobject>>,
    plugs: Vec<PlugState>,
}

#[derive(Debug)]
struct PlugState {
    index: u8,
    /// `typec_plug.num_altmodes`; negative until the driver sets it.
    num_altmodes: i32,
    node: Option<TcbArc<Kobject>>,
}

// ── Formats ───────────────────────────────────────────────────────────

/// `usb_modes[]`.
pub const USB_MODES: [&str; 4] = ["none", "usb2", "usb3", "usb4"];

/// `typec_accessory_modes[]`.
pub fn accessory_name(a: Accessory) -> &'static str {
    match a {
        Accessory::None => "none",
        Accessory::Audio => "analog_audio",
        Accessory::Debug => "debug",
    }
}

/// `typec_pwr_opmodes[]`.
pub fn pwr_opmode_name(m: PwrOpMode) -> &'static str {
    match m {
        PwrOpMode::Usb => "default",
        PwrOpMode::Current1A5 => "1.5A",
        PwrOpMode::Current3A0 => "3.0A",
        PwrOpMode::Pd => "usb_power_delivery",
    }
}

/// `typec_plug_types[]`.
pub fn plug_type_name(t: PlugType) -> &'static str {
    match t {
        PlugType::None => "unknown",
        PlugType::TypeA => "type-a",
        PlugType::TypeB => "type-b",
        PlugType::TypeC => "type-c",
        PlugType::Captive => "captive",
    }
}

/// A BCD release as `usb_typec_revision_show` /
/// `usb_power_delivery_revision_show` print it: `"%d.%d\n"` of the major
/// byte and the minor nibble.
pub fn revision_show(rev: u16) -> String {
    format!("{}.{}\n", (rev >> 8) & 0xff, (rev >> 4) & 0xf)
}

/// `power_role_show`.
pub fn power_role_show(port_type: PortType, role: TypecRole) -> String {
    let s = match (port_type, role) {
        (PortType::Drp, TypecRole::Source) => "[source] sink\n",
        (PortType::Drp, TypecRole::Sink) => "source [sink]\n",
        (_, TypecRole::Source) => "[source]\n",
        (_, TypecRole::Sink) => "[sink]\n",
    };
    s.to_string()
}

/// `typec_roles[]`, indexed by `enum typec_role`.
pub const TYPEC_ROLES: [&str; 2] = ["sink", "source"];

/// `typec_port_power_roles[]`, indexed by `enum typec_port_type`.
pub const TYPEC_PORT_TYPES: [&str; 3] = ["source", "sink", "dual"];

/// `preferred_role_show`: nothing without a preferred role.
pub fn preferred_role_show(prefer: Option<TypecRole>) -> String {
    match prefer {
        Some(TypecRole::Sink) => "sink\n".to_string(),
        Some(TypecRole::Source) => "source\n".to_string(),
        None => String::new(),
    }
}

/// `port_type_show`: a fixed-role port shows only its type; a dual-role
/// port lists all three with the current one bracketed
/// (`typec_port_types_drp[]`).
pub fn port_type_show(fixed: PortType, current: PortType) -> String {
    if fixed != PortType::Drp {
        return format!("[{}]\n", TYPEC_PORT_TYPES[fixed as usize]);
    }
    match current {
        PortType::Src => "[source] sink dual\n",
        PortType::Snk => "source [sink] dual\n",
        PortType::Drp => "source sink [dual]\n",
    }
    .to_string()
}

fn parse_role(buf: &[u8]) -> Option<TypecRole> {
    let buf = buf.split(|b| *b == 0).next().unwrap_or(&[]);
    TYPEC_ROLES
        .iter()
        .position(|r| sysfs_streq(buf, r))
        .map(|i| {
            if i == 0 {
                TypecRole::Sink
            } else {
                TypecRole::Source
            }
        })
}

/// `power_role_store`: `-EOPNOTSUPP` without a PD revision or a `pr_set`,
/// `-EIO` without a PD contract, `-EINVAL` for anything but
/// `sink`/`source`, `-EOPNOTSUPP` on a port that is not dual-role, else
/// the port driver's answer.
pub fn power_role_store(conn: &TypecConnector, buf: &[u8]) -> Result<(), i64> {
    let (op, pd_revision, opmode, port_type) = {
        let g = conn.inner.lock();
        (
            g.pr_set.clone(),
            g.cap.pd_revision,
            g.pwr_opmode,
            g.port_type,
        )
    };
    if pd_revision == 0 {
        return Err(EOPNOTSUPP);
    }
    let op = op.ok_or(EOPNOTSUPP)?;
    if opmode != PwrOpMode::Pd {
        return Err(EIO);
    }
    let role = parse_role(buf).ok_or(EINVAL)?;
    if port_type != PortType::Drp {
        return Err(EOPNOTSUPP);
    }
    narf_filesystem::wait_sync(op(role))
}

/// `vconn_source_store`: `-EOPNOTSUPP` without a PD revision or a
/// `vconn_set`, `-EINVAL` for a non-boolean, else the driver's answer.
pub fn vconn_source_store(conn: &TypecConnector, buf: &[u8]) -> Result<(), i64> {
    let (op, pd_revision) = {
        let g = conn.inner.lock();
        (g.vconn_set.clone(), g.cap.pd_revision)
    };
    if pd_revision == 0 {
        return Err(EOPNOTSUPP);
    }
    let op = op.ok_or(EOPNOTSUPP)?;
    let buf = buf.split(|b| *b == 0).next().unwrap_or(&[]);
    let source = kstrtobool(buf).ok_or(EINVAL)?;
    narf_filesystem::wait_sync(op(if source {
        TypecRole::Source
    } else {
        TypecRole::Sink
    }))
}

/// `preferred_role_store`: `-EOPNOTSUPP` without a `try_role` or on a
/// port that is not dual-role, `-EINVAL` for anything but
/// `sink`/`source`/`none`; the preference is recorded only when the
/// driver accepts it, and an unchanged preference is a no-op.
pub fn preferred_role_store(conn: &TypecConnector, buf: &[u8]) -> Result<(), i64> {
    let (op, port_type, prefer) = {
        let g = conn.inner.lock();
        (g.try_role.clone(), g.port_type, g.prefer_role)
    };
    let op = op.ok_or(EOPNOTSUPP)?;
    if port_type != PortType::Drp {
        return Err(EOPNOTSUPP);
    }
    let buf = buf.split(|b| *b == 0).next().unwrap_or(&[]);
    let role = if sysfs_streq(buf, "none") {
        None
    } else {
        Some(parse_role(buf).ok_or(EINVAL)?)
    };
    if role == prefer {
        return Ok(());
    }
    narf_filesystem::wait_sync(op(role))?;
    let node = {
        let mut g = conn.inner.lock();
        g.prefer_role = role;
        g.class.node.clone()
    };
    if let Some(node) = node {
        notify_change(&node, "preferred_role");
    }
    Ok(())
}

/// `port_type_store`: `-EOPNOTSUPP` without a `port_type_set` or on a
/// fixed-role port, `-EINVAL` for anything but `source`/`sink`/`dual`;
/// the new type is recorded only when the driver accepts it, and an
/// unchanged type is a no-op.
pub fn port_type_store(conn: &TypecConnector, buf: &[u8]) -> Result<(), i64> {
    let (op, fixed, current) = {
        let g = conn.inner.lock();
        (g.port_type_set.clone(), g.cap.port_type, g.port_type)
    };
    let op = op.ok_or(EOPNOTSUPP)?;
    if fixed != PortType::Drp {
        return Err(EOPNOTSUPP);
    }
    let buf = buf.split(|b| *b == 0).next().unwrap_or(&[]);
    let port_type = match TYPEC_PORT_TYPES.iter().position(|t| sysfs_streq(buf, t)) {
        Some(0) => PortType::Src,
        Some(1) => PortType::Snk,
        Some(_) => PortType::Drp,
        None => return Err(EINVAL),
    };
    if port_type == current {
        return Ok(());
    }
    narf_filesystem::wait_sync(op(port_type))?;
    let node = {
        let mut g = conn.inner.lock();
        g.port_type = port_type;
        g.class.node.clone()
    };
    if let Some(node) = node {
        kobject_notify(&node, "power_role");
        notify_change(&node, "port_type");
    }
    Ok(())
}

/// `supported_accessory_modes_show`.
pub fn supported_accessory_modes_show(accessory: &[Accessory]) -> String {
    let names: Vec<&str> = accessory
        .iter()
        .filter(|a| **a != Accessory::None)
        .map(|a| accessory_name(*a))
        .collect();
    if names.is_empty() {
        return "none\n".to_string();
    }
    format!("{}\n", names.join(" "))
}

/// `usb_capability_show`: every supported mode, the port's current one
/// bracketed.
pub fn usb_capability_show(cap: &TypecCapability) -> String {
    let current = cap.usb_mode();
    let modes: Vec<String> = (1..=3)
        .filter(|i| cap.usb_capability & (1 << (i - 1)) != 0)
        .map(|i| {
            if i == current {
                format!("[{}]", USB_MODES[i])
            } else {
                USB_MODES[i].to_string()
            }
        })
        .collect();
    format!("{}\n", modes.join(" "))
}

/// `typec_orientations[]`.
pub fn orientation_name(o: Orientation) -> &'static str {
    match o {
        Orientation::Unknown => "unknown",
        Orientation::Normal => "normal",
        Orientation::Reversed => "reverse",
    }
}

/// `get_pd_product_type` for a cable: the identity's product type when
/// the driver read one (nothing for a type the table does not name), else
/// active or passive from the description.
pub fn cable_type_show(desc: &TypecCableDesc) -> String {
    let name = match desc.identity {
        // PD_IDH_PTYPE; product_type_cable[].
        Some(id) => match (id.id_header >> 27) & 7 {
            0 => Some("not_cable"),
            3 => Some("passive"),
            4 => Some("active"),
            6 => Some("vpd"),
            _ => None,
        },
        None if desc.active => Some("active"),
        None => Some("passive"),
    };
    name.map(|n| format!("{n}\n")).unwrap_or_default()
}

fn yes_no(b: bool) -> String {
    String::from(if b { "yes\n" } else { "no\n" })
}

// ── Tree helpers ──────────────────────────────────────────────────────

/// `/sys/class/typec`.
pub fn class_dir() -> TcbArc<Kobject> {
    class_register("typec")
}

fn virtual_container() -> TcbArc<Kobject> {
    let devices = get_or_create_child(&get_root(), "devices");
    let virt = get_or_create_child(&devices, "virtual");
    get_or_create_child(&virt, "typec")
}

/// Whether `node` is still reachable from the current sysfs root (a test
/// that resets sysfs drops the whole tree).
pub(crate) fn is_attached(node: &TcbArc<Kobject>) -> bool {
    let path = node.path();
    let mut cur = get_root();
    for part in path
        .trim_start_matches("/sys")
        .split('/')
        .filter(|s| !s.is_empty())
    {
        match cur.get_child(part) {
            Some(child) => cur = child,
            None => return false,
        }
    }
    TcbArc::ptr_eq(&cur, node)
}

/// A fresh class device `name` under `parent`: `uevent`, `subsystem`, the
/// `device` link to the parent device and the class link
/// (`device_add_class_symlinks`). A stale node of the same name is
/// replaced.
fn new_device(
    container: &TcbArc<Kobject>,
    name: &str,
    device: Option<&TcbArc<Kobject>>,
    uevent: String,
) -> TcbArc<Kobject> {
    container.remove_child(name);
    let node = Kobject::new_child(container.clone(), name);
    kobject_add_uevent_attr(&node, uevent);
    let class = class_dir();
    node.add_symlink("subsystem", relative_link(&node, &class));
    if let Some(dev) = device {
        node.add_symlink("device", relative_link(&node, dev));
    }
    class.add_symlink(String::from(name), relative_link(&class, &node));
    node
}

/// `device_del` of a class device: `KOBJ_REMOVE`, the class link, the node.
fn remove_device(container: &Kobject, node: &Kobject) {
    kobject_emit_uevent(node, UeventAction::Remove);
    class_dir().remove_symlink(node.name());
    container.remove_child(node.name());
}

/// `sysfs_notify` + `kobject_uevent(KOBJ_CHANGE)` on a device node.
fn notify_change(node: &Kobject, attr: &str) {
    kobject_notify(node, attr);
    kobject_emit_uevent(node, UeventAction::Change);
}

fn port_name(id: u32) -> String {
    format!("port{id}")
}

/// A port attribute rendered from the connector's state.
fn port_attr(
    node: &Kobject,
    conn: &Arc<TypecConnector>,
    name: &'static str,
    show: fn(&ConnectorState) -> String,
) {
    let weak = Arc::downgrade(conn);
    kobject_add_attr(node, name, move || {
        weak.upgrade()
            .map(|c| show(&c.inner.lock()))
            .unwrap_or_default()
    });
}

/// A port attribute that is writable (0644) only when the port driver
/// offers the operation behind it (`typec_attr_is_visible`), else 0444.
fn port_attr_rw(
    node: &Kobject,
    conn: &Arc<TypecConnector>,
    name: &'static str,
    writable: bool,
    show: fn(&ConnectorState) -> String,
    store: fn(&TypecConnector, &[u8]) -> Result<(), i64>,
) {
    if !writable {
        port_attr(node, conn, name, show);
        return;
    }
    let show_weak = Arc::downgrade(conn);
    let store_weak = Arc::downgrade(conn);
    kobject_add_writable_attr(
        node,
        name,
        move || {
            show_weak
                .upgrade()
                .map(|c| show(&c.inner.lock()))
                .unwrap_or_default()
        },
        move |buf| {
            let c = store_weak.upgrade().ok_or(FsError::NoDevice)?;
            store(&c, buf).map_err(store_error)
        },
    );
}

fn partner_attr(
    node: &Kobject,
    conn: &Arc<TypecConnector>,
    name: &'static str,
    show: fn(&TypecPartnerDesc, i32) -> String,
) {
    let weak = Arc::downgrade(conn);
    kobject_add_attr(node, name, move || {
        let Some(c) = weak.upgrade() else {
            return String::new();
        };
        let g = c.inner.lock();
        g.class
            .partner
            .as_ref()
            .map(|p| show(&p.desc, p.num_altmodes))
            .unwrap_or_default()
    });
}

fn cable_attr(
    node: &Kobject,
    conn: &Arc<TypecConnector>,
    name: &'static str,
    show: fn(&TypecCableDesc) -> String,
) {
    let weak = Arc::downgrade(conn);
    kobject_add_attr(node, name, move || {
        let Some(c) = weak.upgrade() else {
            return String::new();
        };
        let g = c.inner.lock();
        g.class
            .cable
            .as_ref()
            .map(|cable| show(&cable.desc))
            .unwrap_or_default()
    });
}

/// `number_of_alternate_modes` of a plug (`typec_plug_attr_is_visible`
/// shows it once the driver set the count).
fn plug_altmodes_attr(node: &Kobject, conn: &Weak<TypecConnector>, index: u8) {
    let weak = conn.clone();
    kobject_add_attr(node, "number_of_alternate_modes", move || {
        let Some(c) = weak.upgrade() else {
            return String::new();
        };
        let g = c.inner.lock();
        g.class
            .cable
            .as_ref()
            .and_then(|cable| cable.plugs.iter().find(|p| p.index == index))
            .map(|p| format!("{}\n", p.num_altmodes))
            .unwrap_or_default()
    });
}

// ── Port ──────────────────────────────────────────────────────────────

/// `typec_register_port`'s `device_add`: the port node with its attributes
/// (`typec_attrs` filtered by `typec_attr_is_visible`), then `KOBJ_ADD`,
/// then any partner and cable already registered. Requires a port number
/// (see `crate::typec_class::typec_register`); idempotent.
pub(crate) fn publish_port(conn: &Arc<TypecConnector>) {
    let (id, parent, fwnode, writable_dr, cap, ops) = {
        let g = conn.inner.lock();
        if g.class.node.is_some() {
            return;
        }
        let Some(id) = g.class.id else {
            return;
        };
        (
            id,
            g.class.parent.clone(),
            g.fwnode.clone(),
            g.cap.data == PortDataCaps::Drd && g.dr_set.is_some(),
            g.cap.clone(),
            (
                g.pr_set.is_some(),
                g.vconn_set.is_some(),
                g.port_type_set.is_some(),
                g.try_role.is_some(),
            ),
        )
    };
    let name = port_name(id);
    // get_device_parent: a class device below a device of another class
    // sits in the parent's `typec/` glue directory.
    let container = match &parent {
        Some(p) => get_or_create_child(p, "typec"),
        None => virtual_container(),
    };
    let node = new_device(
        &container,
        &name,
        parent.as_ref(),
        format!("DEVTYPE=typec_port\nTYPEC_PORT={name}\n"),
    );
    // typec_attrs, typec_attr_is_visible: an attribute is writable only
    // when the port driver offers the operation behind it, and port_type
    // is hidden without port_type_set.
    let (has_pr, has_vconn, has_port_type, has_try) = ops;
    super::data_role::add_data_role_attr(&node, conn, writable_dr);
    port_attr(&node, conn, "power_operation_mode", |g| {
        format!("{}\n", pwr_opmode_name(g.pwr_opmode))
    });
    port_attr_rw(
        &node,
        conn,
        "power_role",
        has_pr,
        |g| power_role_show(g.port_type, g.pwr_role),
        power_role_store,
    );
    port_attr_rw(
        &node,
        conn,
        "preferred_role",
        has_try,
        |g| preferred_role_show(g.prefer_role),
        preferred_role_store,
    );
    if has_port_type {
        port_attr_rw(
            &node,
            conn,
            "port_type",
            true,
            |g| port_type_show(g.cap.port_type, g.port_type),
            port_type_store,
        );
    }
    port_attr(&node, conn, "supported_accessory_modes", |g| {
        supported_accessory_modes_show(&g.cap.accessory)
    });
    port_attr(&node, conn, "usb_power_delivery_revision", |g| {
        revision_show(g.cap.pd_revision)
    });
    port_attr(&node, conn, "usb_typec_revision", |g| {
        revision_show(g.cap.revision)
    });
    port_attr_rw(
        &node,
        conn,
        "vconn_source",
        has_vconn,
        |g| yes_no(g.vconn_role == TypecRole::Source),
        vconn_source_store,
    );
    if cap.orientation_aware {
        port_attr(&node, conn, "orientation", |g| {
            format!("{}\n", orientation_name(g.orientation))
        });
    }
    if cap.usb_capability != 0 {
        port_attr(&node, conn, "usb_capability", |g| {
            usb_capability_show(&g.cap)
        });
    }
    if let Some(f) = &fwnode {
        software_node_notify(&node, f);
    }
    {
        let mut g = conn.inner.lock();
        if g.class.node.is_some() {
            return;
        }
        g.class.node = Some(node.clone());
    }
    kobject_emit_uevent(&node, UeventAction::Add);
    super::usb_power_delivery::port_published(conn, &node);
    super::altmodes::publish_children(conn, AltmodeParent::Port);
    publish_partner(conn);
    publish_cable(conn);
}

/// `typec_unregister_port`: the cable, plugs and partner first, then the
/// port, each with `KOBJ_REMOVE`; the port number is released.
pub(crate) fn unpublish_port(conn: &TypecConnector) {
    let _ = typec_unregister_cable(conn);
    let _ = typec_unregister_partner(conn);
    // ucsi_unregister_altmodes(con, UCSI_RECIPIENT_CON) before the port.
    super::altmodes::unregister_children(conn, AltmodeParent::Port);
    let _ = super::usb_power_delivery::typec_port_set_usb_power_delivery(conn, None);
    let (node, parent, fwnode) = {
        let mut g = conn.inner.lock();
        g.kobj = None;
        g.class.id = None;
        (g.class.node.take(), g.class.parent.take(), g.fwnode.clone())
    };
    let Some(node) = node else {
        return;
    };
    if let Some(f) = &fwnode {
        software_node_notify_remove(&node, f);
    }
    let container = match &parent {
        Some(p) => p.get_child("typec"),
        None => Some(virtual_container()),
    };
    match container {
        Some(container) => {
            remove_device(&container, &node);
            // cleanup_glue_dir.
            if let Some(p) = &parent {
                if container.child_names().is_empty() {
                    p.remove_child("typec");
                }
            }
        }
        None => kobject_emit_uevent(&node, UeventAction::Remove),
    }
}

/// Re-publish a port whose node is missing from the current sysfs tree
/// (after a test reset it), with the partner, cable and plugs it had.
pub(crate) fn republish_if_stale(conn: &Arc<TypecConnector>) {
    let node = {
        let g = conn.inner.lock();
        if g.class.id.is_none() {
            return;
        }
        g.class.node.clone()
    };
    if node.as_ref().is_some_and(is_attached) {
        return;
    }
    {
        let mut g = conn.inner.lock();
        g.kobj = None;
        g.class.node = None;
        if let Some(p) = g.class.partner.as_mut() {
            p.node = None;
        }
        if let Some(c) = g.class.cable.as_mut() {
            c.node = None;
            for plug in &mut c.plugs {
                plug.node = None;
            }
        }
    }
    super::altmodes::forget_nodes(conn);
    publish_port(conn);
}

/// Give `conn` port number `id` under `parent` (or the virtual devices
/// tree), as `typec_register_port` does once the port driver has filled in
/// the capability ([`TypecConnector::set_capability`]) and operations;
/// [`publish_port`] then adds the device. Used through
/// `crate::typec_class::typec_register`.
pub(crate) fn assign_port(conn: &TypecConnector, id: u32, parent: Option<TcbArc<Kobject>>) {
    let mut g = conn.inner.lock();
    g.class.id = Some(id);
    g.class.parent = parent;
}

// ── Partner ───────────────────────────────────────────────────────────

fn publish_partner(conn: &Arc<TypecConnector>) {
    let (port, num_altmodes) = {
        let g = conn.inner.lock();
        let (Some(port), Some(p)) = (g.class.node.clone(), g.class.partner.as_ref()) else {
            return;
        };
        if p.node.is_some() {
            return;
        }
        (port, p.num_altmodes)
    };
    let name = format!("{}-partner", port.name());
    // dev_uevent: DEVTYPE from typec_partner_dev_type.
    let node = new_device(
        &port,
        &name,
        Some(&port),
        "DEVTYPE=typec_partner\n".to_string(),
    );
    // typec_partner_attrs, typec_partner_attr_is_visible: `type` needs an
    // identity and `usb_mode` a USB capability, which NARF partners lack.
    partner_attr(&node, conn, "accessory_mode", |d, _| {
        format!("{}\n", accessory_name(d.accessory))
    });
    partner_attr(&node, conn, "supports_usb_power_delivery", |d, _| {
        yes_no(d.usb_pd)
    });
    partner_attr(&node, conn, "usb_power_delivery_revision", |d, _| {
        revision_show(d.pd_revision)
    });
    if num_altmodes >= 0 {
        partner_attr(&node, conn, "number_of_alternate_modes", |_, n| {
            format!("{n}\n")
        });
    }
    {
        let mut g = conn.inner.lock();
        match g.class.partner.as_mut() {
            Some(p) if p.node.is_none() => p.node = Some(node.clone()),
            _ => {
                drop(g);
                class_dir().remove_symlink(&name);
                port.remove_child(&name);
                return;
            }
        }
    }
    kobject_emit_uevent(&node, UeventAction::Add);
    super::usb_power_delivery::partner_published(conn, &node);
    super::altmodes::publish_children(conn, AltmodeParent::Partner);
}

/// `typec_register_partner`: `-ENODEV` on a port that is not registered,
/// `-EEXIST` when the port already has a partner.
pub fn typec_register_partner(
    conn: &Arc<TypecConnector>,
    desc: TypecPartnerDesc,
) -> Result<(), i64> {
    let _shared = SharedAllocScope::enter();
    {
        let mut g = conn.inner.lock();
        if g.class.id.is_none() {
            return Err(ENODEV);
        }
        if g.class.partner.is_some() {
            return Err(EEXIST);
        }
        g.class.partner = Some(PartnerState {
            desc,
            num_altmodes: -1,
            node: None,
        });
    }
    publish_partner(conn);
    Ok(())
}

/// `typec_unregister_partner`; `-ENODEV` when there is none.
pub fn typec_unregister_partner(conn: &TypecConnector) -> Result<(), i64> {
    // The port driver unregisters the partner's modes first
    // (`ucsi_unregister_partner`, `tcpm_typec_disconnect`); any left go
    // with the partner.
    super::altmodes::unregister_children(conn, AltmodeParent::Partner);
    super::usb_power_delivery::partner_unregistered(conn);
    let (partner, port) = {
        let mut g = conn.inner.lock();
        (g.class.partner.take(), g.class.node.clone())
    };
    let partner = partner.ok_or(ENODEV)?;
    if let (Some(node), Some(port)) = (partner.node, port) {
        remove_device(&port, &node);
    }
    Ok(())
}

/// `typec_partner_set_num_altmodes`: shows `number_of_alternate_modes` and
/// announces the count.
pub fn typec_partner_set_num_altmodes(
    conn: &Arc<TypecConnector>,
    num_altmodes: i32,
) -> Result<(), i64> {
    if num_altmodes < 0 {
        return Err(EINVAL);
    }
    let (node, newly_visible) = {
        let mut g = conn.inner.lock();
        let p = g.class.partner.as_mut().ok_or(ENODEV)?;
        let newly_visible = p.num_altmodes < 0;
        p.num_altmodes = num_altmodes;
        (p.node.clone(), newly_visible)
    };
    if let Some(node) = node {
        if newly_visible {
            partner_attr(&node, conn, "number_of_alternate_modes", |_, n| {
                format!("{n}\n")
            });
        }
        notify_change(&node, "number_of_alternate_modes");
    }
    Ok(())
}

/// `typec_partner_set_pd_revision`: a known revision also marks the partner
/// as PD capable.
pub fn typec_partner_set_pd_revision(conn: &TypecConnector, pd_revision: u16) {
    let (node, became_pd) = {
        let mut g = conn.inner.lock();
        let Some(p) = g.class.partner.as_mut() else {
            return;
        };
        if p.desc.pd_revision == pd_revision {
            return;
        }
        p.desc.pd_revision = pd_revision;
        let became_pd = pd_revision != 0 && !p.desc.usb_pd;
        if became_pd {
            p.desc.usb_pd = true;
        }
        (p.node.clone(), became_pd)
    };
    if let Some(node) = node {
        kobject_notify(&node, "usb_power_delivery_revision");
        if became_pd {
            kobject_notify(&node, "supports_usb_power_delivery");
        }
        kobject_emit_uevent(&node, UeventAction::Change);
    }
}

// ── Cable and plugs ───────────────────────────────────────────────────

fn publish_cable(conn: &Arc<TypecConnector>) {
    let (port, identity) = {
        let g = conn.inner.lock();
        let (Some(port), Some(c)) = (g.class.node.clone(), g.class.cable.as_ref()) else {
            return;
        };
        if c.node.is_some() {
            return;
        }
        (port, c.desc.identity)
    };
    let name = format!("{}-cable", port.name());
    let node = new_device(
        &port,
        &name,
        Some(&port),
        "DEVTYPE=typec_cable\n".to_string(),
    );
    // typec_cable_attrs (no is_visible).
    cable_attr(&node, conn, "type", cable_type_show);
    cable_attr(&node, conn, "plug_type", |d| {
        format!("{}\n", plug_type_name(d.plug_type))
    });
    cable_attr(&node, conn, "usb_power_delivery_revision", |d| {
        revision_show(d.pd_revision)
    });
    // usb_pd_id_groups: only when the driver can provide the identity.
    if let Some(id) = identity {
        let dir = Kobject::new_child(node.clone(), "identity");
        let vdos: [(&'static str, u32); 6] = [
            ("id_header", id.id_header),
            ("cert_stat", id.cert_stat),
            ("product", id.product),
            ("product_type_vdo1", id.vdo[0]),
            ("product_type_vdo2", id.vdo[1]),
            ("product_type_vdo3", id.vdo[2]),
        ];
        for (name, value) in vdos {
            kobject_add_attr(&dir, name, move || format!("0x{value:08x}\n"));
        }
    }
    {
        let mut g = conn.inner.lock();
        match g.class.cable.as_mut() {
            Some(c) if c.node.is_none() => c.node = Some(node.clone()),
            _ => {
                drop(g);
                class_dir().remove_symlink(&name);
                port.remove_child(&name);
                return;
            }
        }
    }
    kobject_emit_uevent(&node, UeventAction::Add);
    let indexes: Vec<u8> = {
        let g = conn.inner.lock();
        g.class
            .cable
            .as_ref()
            .map(|c| c.plugs.iter().map(|p| p.index).collect())
            .unwrap_or_default()
    };
    for index in indexes {
        publish_plug(conn, index);
    }
}

/// `typec_register_cable`: `-ENODEV` on a port that is not registered,
/// `-EEXIST` when the port already has a cable.
pub fn typec_register_cable(conn: &Arc<TypecConnector>, desc: TypecCableDesc) -> Result<(), i64> {
    let _shared = SharedAllocScope::enter();
    {
        let mut g = conn.inner.lock();
        if g.class.id.is_none() {
            return Err(ENODEV);
        }
        if g.class.cable.is_some() {
            return Err(EEXIST);
        }
        g.class.cable = Some(CableState {
            desc,
            node: None,
            plugs: Vec::new(),
        });
    }
    publish_cable(conn);
    Ok(())
}

/// `typec_unregister_cable`, its plugs first; `-ENODEV` when there is none.
pub fn typec_unregister_cable(conn: &TypecConnector) -> Result<(), i64> {
    let indexes: Vec<u8> = {
        let g = conn.inner.lock();
        let c = g.class.cable.as_ref().ok_or(ENODEV)?;
        c.plugs.iter().map(|p| p.index).collect()
    };
    for index in indexes {
        let _ = typec_unregister_plug(conn, index);
    }
    let (cable, port) = {
        let mut g = conn.inner.lock();
        (g.class.cable.take(), g.class.node.clone())
    };
    if let (
        Some(CableState {
            node: Some(node), ..
        }),
        Some(port),
    ) = (cable, port)
    {
        remove_device(&port, &node);
    }
    Ok(())
}

fn publish_plug(conn: &Arc<TypecConnector>, index: u8) {
    let (port, cable, num_altmodes) = {
        let g = conn.inner.lock();
        let (Some(port), Some(c)) = (g.class.node.clone(), g.class.cable.as_ref()) else {
            return;
        };
        let (Some(cable), Some(plug)) = (c.node.clone(), c.plugs.iter().find(|p| p.index == index))
        else {
            return;
        };
        if plug.node.is_some() {
            return;
        }
        (port, cable, plug.num_altmodes)
    };
    // dev_set_name(&plug->dev, "%s-%s", dev_name(cable->dev.parent), name).
    let name = format!("{}-plug{index}", port.name());
    let node = new_device(
        &cable,
        &name,
        Some(&cable),
        "DEVTYPE=typec_plug\n".to_string(),
    );
    if num_altmodes >= 0 {
        plug_altmodes_attr(&node, &Arc::downgrade(conn), index);
    }
    {
        let mut g = conn.inner.lock();
        let slot = g
            .class
            .cable
            .as_mut()
            .and_then(|c| c.plugs.iter_mut().find(|p| p.index == index));
        match slot {
            Some(p) if p.node.is_none() => p.node = Some(node.clone()),
            _ => {
                drop(g);
                class_dir().remove_symlink(&name);
                cable.remove_child(&name);
                return;
            }
        }
    }
    kobject_emit_uevent(&node, UeventAction::Add);
    super::altmodes::publish_children(conn, AltmodeParent::Plug(index));
}

/// `typec_register_plug` with `typec_plug_desc.index` (0 = SOP', 1 =
/// SOP''): `-ENODEV` without a cable, `-EEXIST` for a plug already there.
pub fn typec_register_plug(conn: &Arc<TypecConnector>, index: u8) -> Result<(), i64> {
    let _shared = SharedAllocScope::enter();
    {
        let mut g = conn.inner.lock();
        let c = g.class.cable.as_mut().ok_or(ENODEV)?;
        if c.plugs.iter().any(|p| p.index == index) {
            return Err(EEXIST);
        }
        c.plugs.push(PlugState {
            index,
            num_altmodes: -1,
            node: None,
        });
    }
    publish_plug(conn, index);
    Ok(())
}

/// `typec_unregister_plug`; `-ENODEV` when there is no such plug.
pub fn typec_unregister_plug(conn: &TypecConnector, index: u8) -> Result<(), i64> {
    super::altmodes::unregister_children(conn, AltmodeParent::Plug(index));
    let (plug, cable) = {
        let mut g = conn.inner.lock();
        let c = g.class.cable.as_mut().ok_or(ENODEV)?;
        let pos = c
            .plugs
            .iter()
            .position(|p| p.index == index)
            .ok_or(ENODEV)?;
        (c.plugs.remove(pos), c.node.clone())
    };
    if let (Some(node), Some(cable)) = (plug.node, cable) {
        remove_device(&cable, &node);
    }
    Ok(())
}

/// `typec_plug_set_num_altmodes`.
pub fn typec_plug_set_num_altmodes(
    conn: &Arc<TypecConnector>,
    index: u8,
    num_altmodes: i32,
) -> Result<(), i64> {
    if num_altmodes < 0 {
        return Err(EINVAL);
    }
    let (node, newly_visible) = {
        let mut g = conn.inner.lock();
        let plug = g
            .class
            .cable
            .as_mut()
            .and_then(|c| c.plugs.iter_mut().find(|p| p.index == index))
            .ok_or(ENODEV)?;
        let newly_visible = plug.num_altmodes < 0;
        plug.num_altmodes = num_altmodes;
        (plug.node.clone(), newly_visible)
    };
    if let Some(node) = node {
        if newly_visible {
            plug_altmodes_attr(&node, &Arc::downgrade(conn), index);
        }
        notify_change(&node, "number_of_alternate_modes");
    }
    Ok(())
}

// ── Port state ────────────────────────────────────────────────────────

impl TypecConnector {
    /// Fill in the port's `typec_capability` before it is registered: the
    /// class data, power and VCONN roles restart from the capability's
    /// initial values, as at `typec_register_port`.
    pub fn set_capability(&self, cap: TypecCapability) {
        let mut g = self.inner.lock();
        g.typec_data_role = TypecDataRole::initial(cap.data);
        g.pwr_role = cap.initial_pwr_role();
        g.vconn_role = cap.initial_vconn_role();
        g.port_type = cap.port_type;
        g.prefer_role = None;
        g.cap = cap;
    }

    /// The port's `typec_capability`.
    pub fn capability(&self) -> TypecCapability {
        self.inner.lock().cap.clone()
    }

    /// Install the port driver's `typec_operations.pr_set`.
    pub fn set_pr_set(&self, op: Option<PowerRoleSetFn>) {
        self.inner.lock().pr_set = op;
    }
    /// Whether the port driver installed a `pr_set`.
    pub fn has_pr_set(&self) -> bool {
        self.inner.lock().pr_set.is_some()
    }
    /// Install the port driver's `typec_operations.vconn_set`.
    pub fn set_vconn_set(&self, op: Option<VconnSetFn>) {
        self.inner.lock().vconn_set = op;
    }
    /// Install the port driver's `typec_operations.port_type_set`.
    pub fn set_port_type_set(&self, op: Option<PortTypeSetFn>) {
        self.inner.lock().port_type_set = op;
    }
    /// Install the port driver's `typec_operations.try_role`.
    pub fn set_try_role(&self, op: Option<TryRoleFn>) {
        self.inner.lock().try_role = op;
    }
    /// `typec_port.port_type`: the current type, which `port_type` writes
    /// move away from the capability's fixed type.
    pub fn port_type(&self) -> PortType {
        self.inner.lock().port_type
    }
    /// `typec_port.prefer_role`.
    pub fn preferred_role(&self) -> Option<TypecRole> {
        self.inner.lock().prefer_role
    }

    /// The port's class name (`port<N>`) once registered.
    pub fn port_name(&self) -> Option<String> {
        self.inner.lock().class.id.map(port_name)
    }

    /// `typec_port.pwr_role`.
    pub fn typec_pwr_role(&self) -> TypecRole {
        self.inner.lock().pwr_role
    }

    /// `typec_set_pwr_role`.
    pub fn typec_set_pwr_role(&self, role: TypecRole) {
        let node = {
            let mut g = self.inner.lock();
            if g.pwr_role == role {
                return;
            }
            g.pwr_role = role;
            g.class.node.clone()
        };
        if let Some(node) = node {
            notify_change(&node, "power_role");
        }
    }

    /// `typec_port.vconn_role`.
    pub fn typec_vconn_role(&self) -> TypecRole {
        self.inner.lock().vconn_role
    }

    /// `typec_set_vconn_role`.
    pub fn typec_set_vconn_role(&self, role: TypecRole) {
        let node = {
            let mut g = self.inner.lock();
            if g.vconn_role == role {
                return;
            }
            g.vconn_role = role;
            g.class.node.clone()
        };
        if let Some(node) = node {
            notify_change(&node, "vconn_source");
        }
    }

    /// `typec_port.pwr_opmode`.
    pub fn typec_pwr_opmode(&self) -> PwrOpMode {
        self.inner.lock().pwr_opmode
    }

    /// `typec_set_pwr_opmode`: a PD contract also marks the partner as PD
    /// capable.
    pub fn typec_set_pwr_opmode(&self, opmode: PwrOpMode) {
        let (port, partner) = {
            let mut g = self.inner.lock();
            if g.pwr_opmode == opmode {
                return;
            }
            g.pwr_opmode = opmode;
            let mut partner = None;
            if opmode == PwrOpMode::Pd {
                if let Some(p) = g.class.partner.as_mut() {
                    if !p.desc.usb_pd {
                        p.desc.usb_pd = true;
                        partner = p.node.clone();
                    }
                }
            }
            (g.class.node.clone(), partner)
        };
        if let Some(node) = port {
            notify_change(&node, "power_operation_mode");
        }
        if let Some(node) = partner {
            notify_change(&node, "supports_usb_power_delivery");
        }
    }

    /// Whether a partner is registered on the port.
    pub fn has_partner(&self) -> bool {
        self.inner.lock().class.partner.is_some()
    }

    /// The registered partner's description.
    pub fn partner_desc(&self) -> Option<TypecPartnerDesc> {
        self.inner.lock().class.partner.as_ref().map(|p| p.desc)
    }

    /// The registered partner's alternate-mode count, once set.
    pub fn partner_num_altmodes(&self) -> Option<i32> {
        self.inner
            .lock()
            .class
            .partner
            .as_ref()
            .map(|p| p.num_altmodes)
            .filter(|n| *n >= 0)
    }

    /// Whether a cable is registered on the port.
    pub fn has_cable(&self) -> bool {
        self.inner.lock().class.cable.is_some()
    }

    /// The registered cable's description.
    pub fn cable_desc(&self) -> Option<TypecCableDesc> {
        self.inner.lock().class.cable.as_ref().map(|c| c.desc)
    }

    /// The plug indexes registered on the cable, with their alternate-mode
    /// counts (negative until set).
    pub fn plugs(&self) -> Vec<(u8, i32)> {
        self.inner
            .lock()
            .class
            .cable
            .as_ref()
            .map(|c| c.plugs.iter().map(|p| (p.index, p.num_altmodes)).collect())
            .unwrap_or_default()
    }

    /// Notify pollers of port attribute `attr` and send `KOBJ_CHANGE`, when
    /// the port is published.
    pub(crate) fn notify_port(&self, attr: &str) {
        let node = self.inner.lock().class.node.clone();
        if let Some(node) = node {
            notify_change(&node, attr);
        }
    }

    /// The class port number, for the registry.
    pub(crate) fn class_id(&self) -> Option<u32> {
        self.inner.lock().class.id
    }

    /// The port's sysfs node, while published.
    pub(crate) fn port_node(&self) -> Option<TcbArc<Kobject>> {
        self.inner.lock().class.node.clone()
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "devices_tests.rs"]
mod tests;
