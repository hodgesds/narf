// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Alternate-mode devices of a Type-C port, its partner and its cable plugs.
//!
//! ```text
//! <port>/port<N>.<M>/                              typec_port_alternate_mode
//! <port>/port<N>-partner/port<N>-partner.<M>/      typec_partner_alternate_mode
//! <port>/port<N>-cable/port<N>-plug<P>/port<N>-plug<P>.<M>/
//!                                                  typec_plug_alternate_mode
//!   uevent, subsystem -> /sys/bus/typec
//!   active  mode  svid  vdo
//!   priority      (port modes, on a port with mode control)
//!   description   (partner modes; the typec bus's group)
//!   mode<K>/{vdo,description,active[,supported_roles]}   (K = object position)
//!   port -> the port mode, partner -> the partner mode   (while a driver is bound)
//!   driver -> /sys/bus/typec/drivers/<driver>            (while bound)
//! /sys/bus/typec/devices/<name> -> the node
//! ```
//!
//! A partner or plug mode is bound at registration to the first port mode
//! of the same SVID (`typec_altmode_set_partner`). Each device is announced
//! with `KOBJ_ADD` once its attributes exist and `KOBJ_REMOVE` before it
//! goes; `typec_altmode_update_active` notifies `active` (both copies) and
//! sends `KOBJ_CHANGE`. Mode numbers come from the lowest free index of the
//! parent (`mode_ids`).
//!
//! Linux ref: `drivers/usb/typec/class.c` (`typec_register_altmode`,
//! `typec_port_register_altmode`, `typec_partner_register_altmode`,
//! `typec_plug_register_altmode`, `typec_unregister_altmode`,
//! `typec_altmode_set_partner`, `typec_altmode_put_partner`,
//! `typec_altmode_update_active`, `typec_altmode_attr_is_visible`,
//! `typec_altmode_set_ops`, `typec_mode_set_priority`, `active_store`,
//! `supported_roles_show`, `typec_partner_set_svdm_version`,
//! `typec_get_negotiated_svdm_version`) and `drivers/usb/typec/bus.c`
//! (`typec_group`, `typec_uevent`).
//!
//! LINUX-GAP: no `power/` group is created.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;

use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_uevent_attr, kobject_add_writable_attr,
    kobject_emit_uevent, kobject_notify, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_lib::errno::{EINVAL, ENODEV, EOVERFLOW, EPERM};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::IrqSafeSpinLock;

use super::bus::{self, TypecAltmodeDriver, TypecAltmodeOps, TypecCableOps};
use super::devices::PortType;
use super::{TypecConnector, TypecDataRole};
use crate::fwnode::relative_link;
use crate::usb_role::kstrtobool;
use crate::usb_role::sysfs::store_error;
use narf_lib::tcb_arena::TcbArc;

/// `enum usb_pd_svdm_ver`.
pub const SVDM_VER_1_0: u8 = 0;
pub const SVDM_VER_2_0: u8 = 1;

/// `MODE_DISCOVERY_MAX`: modes one SVID may have.
pub const MODE_DISCOVERY_MAX: usize = 6;

/// The device an alternate mode belongs to (`typec_altmode.dev.parent`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AltmodeParent {
    Port,
    Partner,
    /// A cable plug: 0 = SOP', 1 = SOP''.
    Plug(u8),
}

/// `struct typec_altmode_desc`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TypecAltmodeDesc {
    pub svid: u16,
    /// Object position (`desc->mode`), counted from 1 per SVID.
    pub mode: u8,
    pub vdo: u32,
    /// The power roles a port mode supports (`desc->roles`).
    pub roles: PortType,
    /// A port mode that starts disabled (`desc->inactive`).
    pub inactive: bool,
    /// Mode entry is left to mode selection (`desc->mode_selection`).
    pub mode_selection: bool,
}

impl TypecAltmodeDesc {
    /// A dual-role description of `svid` / `mode` with `vdo`.
    pub const fn new(svid: u16, mode: u8, vdo: u32) -> Self {
        Self {
            svid,
            mode,
            vdo,
            roles: PortType::Drp,
            inactive: false,
            mode_selection: false,
        }
    }
}

/// Mutable state of one alternate mode. Never held across an ops or driver
/// call, a mux set or a sysfs operation.
struct AltState {
    registered: bool,
    active: bool,
    desc: Option<&'static str>,
    priority: u8,
    ops: Option<Arc<dyn TypecAltmodeOps>>,
    /// A port mode: the port driver's SOP' ops (`cable_ops`).
    cable_ops: Option<Arc<dyn TypecCableOps>>,
    drvdata: Option<Arc<dyn Any + Send + Sync>>,
    driver: Option<Arc<dyn TypecAltmodeDriver>>,
    /// A partner or plug mode: the port mode it is bound to (`partner`,
    /// holding a reference as `device_find_child` does).
    port_mode: Option<Arc<TypecAltmode>>,
    /// A port mode: its partner mode and its plugs' modes (`partner`,
    /// `plug[]`).
    partner_mode: Option<Weak<TypecAltmode>>,
    plug_modes: [Option<Weak<TypecAltmode>>; 2],
    node: Option<TcbArc<Kobject>>,
}

/// `struct altmode` / `struct typec_altmode`.
pub struct TypecAltmode {
    svid: u16,
    mode: u8,
    vdo: u32,
    roles: PortType,
    mode_selection: bool,
    parent: AltmodeParent,
    /// The index in the parent's `mode_ids`: the `.<M>` of the name.
    id: u32,
    conn: Weak<TypecConnector>,
    st: IrqSafeSpinLock<AltState>,
}

impl core::fmt::Debug for TypecAltmode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TypecAltmode")
            .field("svid", &self.svid)
            .field("mode", &self.mode)
            .field("vdo", &self.vdo)
            .field("parent", &self.parent)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The alternate modes registered on one connector, and the port facts
/// they need (`typec_capability.svdm_version`, `.no_mode_control`, the
/// partner's negotiated SVDM version).
#[derive(Debug)]
pub(crate) struct AltmodeSet {
    port: Vec<Arc<TypecAltmode>>,
    partner: Vec<Arc<TypecAltmode>>,
    plugs: [Vec<Arc<TypecAltmode>>; 2],
    port_svdm: u8,
    /// `typec_partner.svdm_version` once lowered by the port driver; the
    /// partner starts at the port's.
    partner_svdm: Option<u8>,
    mode_control: bool,
}

impl Default for AltmodeSet {
    fn default() -> Self {
        Self {
            port: Vec::new(),
            partner: Vec::new(),
            plugs: [Vec::new(), Vec::new()],
            port_svdm: SVDM_VER_1_0,
            partner_svdm: None,
            // !typec_capability.no_mode_control (false by default).
            mode_control: true,
        }
    }
}

impl AltmodeSet {
    fn list(&self, parent: AltmodeParent) -> &Vec<Arc<TypecAltmode>> {
        match parent {
            AltmodeParent::Port => &self.port,
            AltmodeParent::Partner => &self.partner,
            AltmodeParent::Plug(i) => &self.plugs[usize::from(i.min(1))],
        }
    }

    fn list_mut(&mut self, parent: AltmodeParent) -> &mut Vec<Arc<TypecAltmode>> {
        match parent {
            AltmodeParent::Port => &mut self.port,
            AltmodeParent::Partner => &mut self.partner,
            AltmodeParent::Plug(i) => &mut self.plugs[usize::from(i.min(1))],
        }
    }
}

// ── Accessors ─────────────────────────────────────────────────────────

impl TypecAltmode {
    pub fn svid(&self) -> u16 {
        self.svid
    }
    /// Object position (`typec_altmode.mode`).
    pub fn mode(&self) -> u8 {
        self.mode
    }
    pub fn vdo(&self) -> u32 {
        self.vdo
    }
    pub fn roles(&self) -> PortType {
        self.roles
    }
    pub fn mode_selection(&self) -> bool {
        self.mode_selection
    }
    pub fn parent(&self) -> AltmodeParent {
        self.parent
    }
    pub fn is_port(&self) -> bool {
        self.parent == AltmodeParent::Port
    }
    pub fn id(&self) -> u32 {
        self.id
    }
    /// The connector the mode belongs to, while it exists.
    pub fn connector(&self) -> Option<Arc<TypecConnector>> {
        self.conn.upgrade()
    }
    pub fn is_registered(&self) -> bool {
        self.st.lock().registered
    }
    pub fn is_active(&self) -> bool {
        self.st.lock().active
    }
    /// `typec_altmode.desc`.
    pub fn description(&self) -> Option<&'static str> {
        self.st.lock().desc
    }
    /// Set `typec_altmode.desc`, as a driver does at probe.
    pub fn set_description(&self, desc: Option<&'static str>) {
        self.st.lock().desc = desc;
    }
    pub fn priority(&self) -> u8 {
        self.st.lock().priority
    }
    /// The installed ops (`typec_altmode.ops`).
    pub fn ops(&self) -> Option<Arc<dyn TypecAltmodeOps>> {
        self.st.lock().ops.clone()
    }
    /// The installed cable ops (`typec_altmode.cable_ops`).
    pub fn cable_ops(&self) -> Option<Arc<dyn TypecCableOps>> {
        self.st.lock().cable_ops.clone()
    }
    /// `typec_altmode_set_drvdata`.
    pub fn set_drvdata(&self, data: Option<Arc<dyn Any + Send + Sync>>) {
        self.st.lock().drvdata = data;
    }
    /// `typec_altmode_get_drvdata`.
    pub fn drvdata(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        self.st.lock().drvdata.clone()
    }
    /// The bound driver's name.
    pub fn driver_name(&self) -> Option<&'static str> {
        self.st.lock().driver.as_ref().map(|d| d.name())
    }
    pub(crate) fn driver(&self) -> Option<Arc<dyn TypecAltmodeDriver>> {
        self.st.lock().driver.clone()
    }
    pub(crate) fn set_driver(&self, driver: Option<Arc<dyn TypecAltmodeDriver>>) {
        self.st.lock().driver = driver;
    }
    /// The mode's sysfs node, once published.
    pub fn kobject(&self) -> Option<TcbArc<Kobject>> {
        self.st.lock().node.clone()
    }
    /// `typec_altmode_get_partner`: a partner or plug mode's port mode, a
    /// port mode's partner mode.
    pub fn partner(&self) -> Option<Arc<TypecAltmode>> {
        let g = self.st.lock();
        match self.parent {
            AltmodeParent::Port => g.partner_mode.as_ref().and_then(Weak::upgrade),
            _ => g.port_mode.clone(),
        }
    }
    /// `typec_altmode_get_plug` of a partner mode: the cable plug mode
    /// bound to the same port mode.
    pub fn plug(&self, index: u8) -> Option<Arc<TypecAltmode>> {
        let port = self.st.lock().port_mode.clone()?;
        let g = port.st.lock();
        g.plug_modes
            .get(usize::from(index))?
            .as_ref()
            .and_then(Weak::upgrade)
    }

    /// The device name: `<parent>.<id>`.
    pub fn name(&self) -> Option<String> {
        let conn = self.conn.upgrade()?;
        let port = conn.port_name()?;
        Some(match self.parent {
            AltmodeParent::Port => format!("{port}.{}", self.id),
            AltmodeParent::Partner => format!("{port}-partner.{}", self.id),
            AltmodeParent::Plug(i) => format!("{port}-plug{i}.{}", self.id),
        })
    }

    /// `typec_altmode_set_ops`: install the ops and refresh `active`'s
    /// visibility (writable on a partner mode with `activate` on a port
    /// with mode control).
    pub fn set_ops(self: &Arc<Self>, ops: Option<Arc<dyn TypecAltmodeOps>>) {
        if let Some(ops) = &ops {
            narf_memory::debug_assert_shared(&**ops);
        }
        let node = {
            let mut g = self.st.lock();
            g.ops = ops;
            g.node.clone()
        };
        if let Some(node) = node {
            add_active_attr(self, &node);
        }
    }

    /// Install the port driver's SOP' ops on a port mode
    /// (`typec_port_register_cable_ops` does this for a list).
    pub fn set_cable_ops(&self, ops: Option<Arc<dyn TypecCableOps>>) {
        self.st.lock().cable_ops = ops;
    }
}

// ── Formats ───────────────────────────────────────────────────────────

/// `supported_roles_show`.
pub fn supported_roles_show(roles: PortType) -> &'static str {
    match roles {
        PortType::Src => "source\n",
        PortType::Snk => "sink\n",
        PortType::Drp => "source sink\n",
    }
}

/// `active_show`.
fn yes_no(b: bool) -> String {
    String::from(if b { "yes\n" } else { "no\n" })
}

/// The `uevent` body: `dev_uevent`'s `DEVTYPE` and `DRIVER`, then
/// `typec_uevent`'s `SVID`, `MODE` and `MODALIAS` for a partner mode.
pub fn altmode_uevent_body(alt: &TypecAltmode, driver: Option<&str>) -> String {
    let devtype = match alt.parent {
        AltmodeParent::Port => "typec_port_alternate_mode",
        AltmodeParent::Partner => "typec_partner_alternate_mode",
        AltmodeParent::Plug(_) => "typec_plug_alternate_mode",
    };
    let mut body = format!("DEVTYPE={devtype}\n");
    if let Some(d) = driver {
        body.push_str(&format!("DRIVER={d}\n"));
    }
    if alt.parent == AltmodeParent::Partner {
        body.push_str(&format!(
            "SVID={:04X}\nMODE={}\nMODALIAS=typec:id{:04X}\n",
            alt.svid, alt.mode, alt.svid
        ));
    }
    body
}

// ── Port facts ────────────────────────────────────────────────────────

impl TypecConnector {
    /// `typec_capability.svdm_version`: the SVDM version the port speaks.
    pub fn set_svdm_version(&self, version: u8) {
        self.inner.lock().altmodes.port_svdm = version;
    }

    /// `!typec_capability.no_mode_control`: whether user space may enter
    /// and leave modes (and order them by `priority`).
    pub fn set_mode_control(&self, mode_control: bool) {
        self.inner.lock().altmodes.mode_control = mode_control;
    }

    pub fn mode_control(&self) -> bool {
        self.inner.lock().altmodes.mode_control
    }

    /// The port's alternate modes, in registration order.
    pub fn port_altmodes(&self) -> Vec<Arc<TypecAltmode>> {
        self.inner.lock().altmodes.port.clone()
    }

    /// The partner's alternate modes, in registration order.
    pub fn partner_altmodes(&self) -> Vec<Arc<TypecAltmode>> {
        self.inner.lock().altmodes.partner.clone()
    }

    /// The alternate modes of cable plug `index`.
    pub fn plug_altmodes(&self, index: u8) -> Vec<Arc<TypecAltmode>> {
        self.inner
            .lock()
            .altmodes
            .list(AltmodeParent::Plug(index))
            .clone()
    }
}

/// `typec_partner_set_svdm_version`.
pub fn typec_partner_set_svdm_version(conn: &TypecConnector, version: u8) {
    conn.inner.lock().altmodes.partner_svdm = Some(version);
}

/// `typec_get_negotiated_svdm_version`: the partner's SVDM version,
/// `-ENODEV` without a partner.
pub fn typec_get_negotiated_svdm_version(conn: &TypecConnector) -> Result<u8, i64> {
    if !conn.has_partner() {
        return Err(ENODEV);
    }
    let g = conn.inner.lock();
    Ok(g.altmodes.partner_svdm.unwrap_or(g.altmodes.port_svdm))
}

/// `typec_altmode_get_svdm_version`.
pub fn typec_altmode_get_svdm_version(alt: &TypecAltmode) -> Result<u8, i64> {
    let conn = alt.connector().ok_or(ENODEV)?;
    typec_get_negotiated_svdm_version(&conn)
}

/// `typec_altmode_get_data_role`: the port's data role.
pub fn typec_altmode_get_data_role(alt: &TypecAltmode) -> Option<TypecDataRole> {
    alt.connector().map(|c| c.typec_data_role())
}

// ── Registration ──────────────────────────────────────────────────────

/// The parent device's node, when it is published.
fn parent_node(conn: &TypecConnector, parent: AltmodeParent) -> Option<TcbArc<Kobject>> {
    let port = conn.port_node()?;
    let port_name = String::from(port.name());
    match parent {
        AltmodeParent::Port => Some(port),
        AltmodeParent::Partner => port.get_child(&format!("{port_name}-partner")),
        AltmodeParent::Plug(i) => port
            .get_child(&format!("{port_name}-cable"))?
            .get_child(&format!("{port_name}-plug{i}")),
    }
}

/// Whether the parent device exists (`-ENODEV` otherwise).
fn parent_exists(conn: &TypecConnector, parent: AltmodeParent) -> bool {
    match parent {
        AltmodeParent::Port => conn.class_id().is_some(),
        AltmodeParent::Partner => conn.has_partner(),
        AltmodeParent::Plug(i) => conn.plugs().iter().any(|p| p.0 == i),
    }
}

/// `typec_register_altmode`.
fn register(
    conn: &Arc<TypecConnector>,
    parent: AltmodeParent,
    desc: &TypecAltmodeDesc,
) -> Result<Arc<TypecAltmode>, i64> {
    let _shared = SharedAllocScope::enter();
    if !parent_exists(conn, parent) {
        return Err(ENODEV);
    }
    let alt = {
        let mut g = conn.inner.lock();
        let list = g.altmodes.list(parent);
        // altmode_id_get: the lowest free index.
        let id = (0u32..)
            .find(|i| !list.iter().any(|a| a.id == *i))
            .unwrap_or(0);
        // typec_altmode_set_partner: the first port mode of the SVID.
        let port_mode = match parent {
            AltmodeParent::Port => None,
            _ => g
                .altmodes
                .port
                .iter()
                .find(|a| a.svid == desc.svid)
                .cloned(),
        };
        let alt = Arc::new(TypecAltmode {
            svid: desc.svid,
            mode: desc.mode,
            vdo: desc.vdo,
            roles: desc.roles,
            mode_selection: desc.mode_selection,
            parent,
            id,
            conn: Arc::downgrade(conn),
            st: IrqSafeSpinLock::new(AltState {
                registered: true,
                // A port mode is enabled by default.
                active: parent == AltmodeParent::Port && !desc.inactive,
                desc: None,
                priority: 0,
                ops: None,
                cable_ops: None,
                drvdata: None,
                driver: None,
                port_mode: port_mode.clone(),
                partner_mode: None,
                plug_modes: [None, None],
                node: None,
            }),
        });
        if let Some(port_mode) = &port_mode {
            let mut p = port_mode.st.lock();
            match parent {
                AltmodeParent::Plug(i) => {
                    p.plug_modes[usize::from(i.min(1))] = Some(Arc::downgrade(&alt))
                }
                _ => p.partner_mode = Some(Arc::downgrade(&alt)),
            }
        }
        g.altmodes.list_mut(parent).push(alt.clone());
        alt
    };
    if parent == AltmodeParent::Port {
        // typec_port_register_altmode: typec_mode_set_priority(adev, 0).
        if let Err(e) = typec_mode_set_priority(&alt, 0) {
            typec_unregister_altmode(&alt);
            return Err(e);
        }
    }
    if let Some(node) = parent_node(conn, parent) {
        publish(&alt, &node);
    }
    // bus_probe_device: a partner mode is offered to the typec drivers.
    bus::bus_probe_device(&alt);
    Ok(alt)
}

/// `typec_port_register_altmode`: `-ENODEV` on a port that is not
/// registered.
pub fn typec_port_register_altmode(
    conn: &Arc<TypecConnector>,
    desc: &TypecAltmodeDesc,
) -> Result<Arc<TypecAltmode>, i64> {
    register(conn, AltmodeParent::Port, desc)
}

/// `typec_partner_register_altmode`: `-ENODEV` without a partner.
pub fn typec_partner_register_altmode(
    conn: &Arc<TypecConnector>,
    desc: &TypecAltmodeDesc,
) -> Result<Arc<TypecAltmode>, i64> {
    register(conn, AltmodeParent::Partner, desc)
}

/// `typec_plug_register_altmode`: `-ENODEV` without plug `index`.
pub fn typec_plug_register_altmode(
    conn: &Arc<TypecConnector>,
    index: u8,
    desc: &TypecAltmodeDesc,
) -> Result<Arc<TypecAltmode>, i64> {
    register(conn, AltmodeParent::Plug(index), desc)
}

/// `typec_unregister_altmode`: a bound driver is removed first (the mode
/// leaves an active state through the safe state), then the device goes
/// with `KOBJ_REMOVE`; a partner or plug mode releases its port mode.
pub fn typec_unregister_altmode(alt: &Arc<TypecAltmode>) {
    {
        let mut g = alt.st.lock();
        if !g.registered {
            return;
        }
        g.registered = false;
    }
    bus::bus_remove_device(alt);
    let (node, port_mode) = {
        let mut g = alt.st.lock();
        (g.node.take(), g.port_mode.take())
    };
    if let Some(node) = node {
        unpublish(alt, &node);
    }
    // typec_altmode_put_partner.
    if let Some(port_mode) = port_mode {
        let mut p = port_mode.st.lock();
        match alt.parent {
            AltmodeParent::Plug(i) => p.plug_modes[usize::from(i.min(1))] = None,
            _ => p.partner_mode = None,
        }
    }
    if let Some(conn) = alt.conn.upgrade() {
        conn.inner
            .lock()
            .altmodes
            .list_mut(alt.parent)
            .retain(|a| !Arc::ptr_eq(a, alt));
    }
}

/// Unregister every mode of `parent`, newest first (the port driver's
/// `ucsi_unregister_altmodes` order is the array order; removal order
/// does not change the result). Clears a lowered partner SVDM version
/// with the partner's modes.
pub(crate) fn unregister_children(conn: &TypecConnector, parent: AltmodeParent) {
    let modes: Vec<Arc<TypecAltmode>> = {
        let mut g = conn.inner.lock();
        if parent == AltmodeParent::Partner {
            g.altmodes.partner_svdm = None;
        }
        g.altmodes.list(parent).clone()
    };
    for alt in modes {
        typec_unregister_altmode(&alt);
    }
}

/// Publish the modes of `parent` under its freshly published node.
pub(crate) fn publish_children(conn: &TypecConnector, parent: AltmodeParent) {
    let Some(node) = parent_node(conn, parent) else {
        return;
    };
    let modes = conn.inner.lock().altmodes.list(parent).clone();
    for alt in modes {
        publish(&alt, &node);
    }
}

/// Forget every mode's node (the sysfs tree they were in is gone).
pub(crate) fn forget_nodes(conn: &TypecConnector) {
    let all: Vec<Arc<TypecAltmode>> = {
        let g = conn.inner.lock();
        let s = &g.altmodes;
        s.port
            .iter()
            .chain(&s.partner)
            .chain(&s.plugs[0])
            .chain(&s.plugs[1])
            .cloned()
            .collect()
    };
    for alt in all {
        alt.st.lock().node = None;
    }
}

// ── Active state and priority ─────────────────────────────────────────

/// `typec_altmode_update_active`: record the state, notify `active` in
/// `mode<K>/` and at the top, send `KOBJ_CHANGE`.
pub fn typec_altmode_update_active(alt: &TypecAltmode, active: bool) {
    let node = {
        let mut g = alt.st.lock();
        if g.active == active {
            return;
        }
        g.active = active;
        g.node.clone()
    };
    if let Some(node) = node {
        if let Some(dir) = node.get_child(&format!("mode{}", alt.mode)) {
            kobject_notify(&dir, "active");
        }
        kobject_notify(&node, "active");
        kobject_emit_uevent(&node, UeventAction::Change);
    }
}

/// `typec_mode_set_priority`: give `alt` `priority`, moving any other port
/// mode with the same priority one up (and so on); `-EOVERFLOW` when no
/// free priority at or above `priority` exists.
pub fn typec_mode_set_priority(alt: &Arc<TypecAltmode>, priority: u8) -> Result<(), i64> {
    let conn = alt.connector().ok_or(ENODEV)?;
    let others: Vec<Arc<TypecAltmode>> = conn
        .port_altmodes()
        .into_iter()
        .filter(|a| !Arc::ptr_eq(a, alt))
        .collect();
    let taken = |p: u8| others.iter().any(|a| a.priority() == p);
    // The overflow check: some priority from `priority` up must be free.
    let mut p = priority;
    while taken(p) {
        p = p.checked_add(1).ok_or(EOVERFLOW)?;
    }
    alt.st.lock().priority = priority;
    // increment_duplicated_priority, until no mode collides.
    let mut target = alt.clone();
    loop {
        let want = target.priority();
        let Some(next) = others
            .iter()
            .find(|a| !Arc::ptr_eq(a, &target) && a.priority() == want)
        else {
            break;
        };
        {
            let mut g = next.st.lock();
            g.priority = g.priority.wrapping_add(1);
        }
        target = next.clone();
    }
    Ok(())
}

/// `active_store`: a port mode is enabled or disabled (a partner in the
/// mode leaves it first); a partner mode is entered or left through its
/// driver's `activate`, `-EPERM` to enter while the port mode is
/// disabled. Enter and exit may sleep: the store waits through
/// [`narf_filesystem::wait_sync`].
pub fn active_store(alt: &Arc<TypecAltmode>, buf: &[u8]) -> Result<(), i64> {
    let enter = kstrtobool(buf).ok_or(EINVAL)?;
    if alt.is_active() == enter {
        return Ok(());
    }
    if alt.is_port() {
        typec_altmode_update_active(alt, enter);
        if let Some(partner) = alt.partner() {
            if !enter && partner.is_active() {
                let _ = narf_filesystem::wait_sync(bus::typec_altmode_exit(&partner));
            }
        }
    } else if let Some(port) = alt.partner() {
        if enter && !port.is_active() {
            return Err(EPERM);
        }
    }
    // With no driver, the mode is not entered.
    if let Some(ops) = alt.ops() {
        if let Some(fut) = ops.activate(alt, enter) {
            narf_filesystem::wait_sync(fut)?;
        }
    }
    Ok(())
}

/// `priority_store`: `kstrtou8`, then `typec_mode_set_priority`.
fn priority_store(alt: &Arc<TypecAltmode>, buf: &[u8]) -> Result<(), i64> {
    let s = core::str::from_utf8(buf).map_err(|_| EINVAL)?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    let s = s.strip_prefix('+').unwrap_or(s);
    let val: u8 = s.parse().map_err(|_| EINVAL)?;
    typec_mode_set_priority(alt, val)
}

// ── Sysfs ─────────────────────────────────────────────────────────────

fn alt_attr(
    node: &Kobject,
    alt: &Arc<TypecAltmode>,
    name: &'static str,
    show: fn(&TypecAltmode) -> String,
) {
    let weak = Arc::downgrade(alt);
    kobject_add_attr(node, name, move || {
        weak.upgrade().map(|a| show(&a)).unwrap_or_default()
    });
}

fn add_writable_active(node: &Kobject, alt: &Arc<TypecAltmode>) {
    let show = Arc::downgrade(alt);
    let store = Arc::downgrade(alt);
    kobject_add_writable_attr(
        node,
        "active",
        move || {
            show.upgrade()
                .map(|a| yes_no(a.is_active()))
                .unwrap_or_default()
        },
        move |buf| {
            let a = store.upgrade().ok_or(FsError::NoDevice)?;
            active_store(&a, buf).map_err(store_error)
        },
    );
}

/// The top-level `active` (`typec_altmode_attr_is_visible`): writable on a
/// port mode; on a partner or plug mode only with mode control and an
/// `activate` op, else 0444.
fn add_active_attr(alt: &Arc<TypecAltmode>, node: &Kobject) {
    let writable = alt.is_port()
        || (alt.connector().is_some_and(|c| c.mode_control())
            && alt.ops().is_some_and(|o| o.activate(alt, false).is_some()));
    narf_filesystem::sysfs::kobject_remove_attr(node, "active");
    if writable {
        add_writable_active(node, alt);
    } else {
        alt_attr(node, alt, "active", |a| yes_no(a.is_active()));
    }
}

fn description_show(a: &TypecAltmode) -> String {
    format!("{}\n", a.description().unwrap_or(""))
}

/// The `/sys/bus/typec` directory (`bus_register(&typec_bus)`).
pub fn bus_dir() -> TcbArc<Kobject> {
    let root = narf_filesystem::sysfs::get_root();
    let bus = get_or_create_child(&get_or_create_child(&root, "bus"), "typec");
    let _ = get_or_create_child(&bus, "devices");
    let _ = get_or_create_child(&bus, "drivers");
    bus
}

/// `device_add` of an alternate mode under `parent`: the node with its
/// groups, the bus links, then `KOBJ_ADD`. Idempotent.
fn publish(alt: &Arc<TypecAltmode>, parent: &TcbArc<Kobject>) {
    if alt.kobject().is_some() || !alt.is_registered() {
        return;
    }
    let Some(name) = alt.name() else {
        return;
    };
    parent.remove_child(&name);
    let node = Kobject::new_child(parent.clone(), name.as_str());
    kobject_add_uevent_attr(&node, altmode_uevent_body(alt, alt.driver_name()));
    let bus = bus_dir();
    node.add_symlink("subsystem", relative_link(&node, &bus));
    // typec_altmode_groups.
    add_active_attr(alt, &node);
    alt_attr(&node, alt, "mode", |a| format!("{}\n", a.mode));
    alt_attr(&node, alt, "svid", |a| format!("{:04x}\n", a.svid));
    alt_attr(&node, alt, "vdo", |a| format!("0x{:08x}\n", a.vdo));
    if alt.is_port() && alt.connector().is_some_and(|c| c.mode_control()) {
        let show = Arc::downgrade(alt);
        let store = Arc::downgrade(alt);
        kobject_add_writable_attr(
            &node,
            "priority",
            move || {
                show.upgrade()
                    .map(|a| format!("{}\n", a.priority()))
                    .unwrap_or_default()
            },
            move |buf| {
                let a = store.upgrade().ok_or(FsError::NoDevice)?;
                priority_store(&a, buf).map_err(store_error)
            },
        );
    }
    // typec_bus's typec_group: `description` on partner modes only.
    if alt.parent == AltmodeParent::Partner {
        alt_attr(&node, alt, "description", description_show);
    }
    // The mode<K> group (`alt->group`).
    let dir = Kobject::new_child(node.clone(), format!("mode{}", alt.mode));
    alt_attr(&dir, alt, "vdo", |a| format!("0x{:08x}\n", a.vdo));
    alt_attr(&dir, alt, "description", description_show);
    add_writable_active(&dir, alt);
    if alt.is_port() {
        alt_attr(&dir, alt, "supported_roles", |a| {
            String::from(supported_roles_show(a.roles))
        });
    }
    let devices = get_or_create_child(&bus, "devices");
    devices.add_symlink(name.clone(), relative_link(&devices, &node));
    {
        let mut g = alt.st.lock();
        if g.node.is_some() || !g.registered {
            drop(g);
            devices.remove_symlink(&name);
            parent.remove_child(&name);
            return;
        }
        g.node = Some(node.clone());
    }
    kobject_emit_uevent(&node, UeventAction::Add);
    // A driver bound before the node existed gets its links and groups.
    bus::driver_sysfs_add(alt);
}

/// `device_del`: `KOBJ_REMOVE`, the bus link, the node.
fn unpublish(alt: &TypecAltmode, node: &TcbArc<Kobject>) {
    kobject_emit_uevent(node, UeventAction::Remove);
    if let Some(devices) = bus_dir().get_child("devices") {
        devices.remove_symlink(node.name());
    }
    // The parent node owns the child entry.
    if let Some(conn) = alt.conn.upgrade() {
        if let Some(parent) = parent_node(&conn, alt.parent) {
            parent.remove_child(node.name());
        }
    }
}

/// Re-render the `uevent` body after a bind or unbind (`DRIVER=`).
pub(crate) fn refresh_uevent(alt: &TypecAltmode) {
    if let Some(node) = alt.kobject() {
        kobject_add_uevent_attr(&node, altmode_uevent_body(alt, alt.driver_name()));
    }
}

/// Every registered partner mode of every class port, for driver attach.
pub(crate) fn all_partner_modes() -> Vec<Arc<TypecAltmode>> {
    let ports: Vec<Arc<TypecConnector>> = crate::typec_class::TYPEC_REGISTRY.lock().clone();
    ports.iter().flat_map(|c| c.partner_altmodes()).collect()
}

/// `typec_cable_altmode_unsupported`: whether the attached cable cannot
/// carry `alt` (`typec_cable_check_altmode_support` says not supported).
/// A cable with an SOP' mode paired with `alt`'s port mode supports it; an
/// unknown identity says nothing; an identity with no ID Header (no
/// e-marker), a USB 2.0-only passive cable and an active cable without
/// such a mode do not.
pub fn typec_cable_altmode_unsupported(alt: &TypecAltmode) -> bool {
    if alt.plug(0).is_some() {
        return false;
    }
    let Some(conn) = alt.connector() else {
        return false;
    };
    let Some(identity) = conn.cable_desc().and_then(|d| d.identity) else {
        return false;
    };
    if identity.id_header == 0 {
        return true;
    }
    // PD_IDH_PTYPE: IDH_PTYPE_PCABLE (3) / IDH_PTYPE_ACABLE (4);
    // VDO_TYPEC_CABLE_SPEED == CABLE_USB2_ONLY (0).
    match (identity.id_header >> 27) & 7 {
        3 => identity.vdo[0] & 7 == 0,
        4 => true,
        _ => false,
    }
}

/// `typec_match_altmode`: the mode of `svid` and object position `mode`.
pub fn typec_match_altmode(
    modes: &[Arc<TypecAltmode>],
    svid: u16,
    mode: u8,
) -> Option<Arc<TypecAltmode>> {
    modes
        .iter()
        .find(|a| a.svid == svid && a.mode == mode)
        .cloned()
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "altmodes_tests.rs"]
mod tests;
