// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Firmware nodes and connection lookup.
//!
//! The subset of Linux's unified device-property layer
//! (`drivers/base/property.c`) and software nodes (`drivers/base/swnode.c`)
//! that connector-class lookups need: a provider registers under a firmware
//! node, and a consumer finds it by following a named connection from its own
//! node — a reference property (`usb-role-switch = <&sw>`) or a graph
//! endpoint (`port@N/endpoint/remote-endpoint`).
//!
//! A [`Fwnode`] names a node in one of three namespaces. Software nodes are
//! kept here ([`software_node_register`]); ACPI and Devicetree nodes are
//! served by a [`FwnodeBackend`] the crate owning that firmware installs
//! ([`install_backend`]): this crate takes no AML or FDT dependency. A node
//! whose kind has no backend has no properties, children or parent, so every
//! lookup through it finds nothing — never an invented connection.
//!
//! [`fwnode_connection_find_match`] is Linux's matcher: graph endpoints
//! first (`fwnode_graph_devcon_matches`), then references
//! (`fwnode_devcon_matches`); the first non-`None` answer, which may be a
//! deferral, is returned.

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use narf_filesystem::sysfs::{get_or_create_child, get_root, Kobject};
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::TcbArc;

/// One firmware node.
///
/// Linux analogue: `struct fwnode_handle`, whose `ops` select the ACPI,
/// OF or software-node backend.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fwnode {
    /// An ACPI namespace node, by absolute path (`\_SB.PCI0.XHC`).
    Acpi(String),
    /// A Devicetree node, by full path (`/soc@0/usb@a600000`).
    Of(String),
    /// A software node, by its unique name (`intel-xhci-usb-sw`).
    Software(String),
}

/// The namespace a [`Fwnode`] lives in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FwnodeKind {
    Acpi,
    Of,
    Software,
}

impl Fwnode {
    pub fn kind(&self) -> FwnodeKind {
        match self {
            Fwnode::Acpi(_) => FwnodeKind::Acpi,
            Fwnode::Of(_) => FwnodeKind::Of,
            Fwnode::Software(_) => FwnodeKind::Software,
        }
    }

    /// The node's identifier within its namespace.
    pub fn id(&self) -> &str {
        match self {
            Fwnode::Acpi(s) | Fwnode::Of(s) | Fwnode::Software(s) => s,
        }
    }
}

/// Property and topology access for one firmware namespace.
///
/// Linux analogue: `struct fwnode_operations`. Implementations answer
/// from the firmware they parse and never invent a property.
pub trait FwnodeBackend: Send + Sync {
    /// `fwnode_property_present`.
    fn property_present(&self, node: &Fwnode, name: &str) -> bool;
    /// `fwnode_property_read_u32` (first element of an integer property).
    fn property_read_u32(&self, node: &Fwnode, name: &str) -> Option<u32>;
    /// `fwnode_property_match_string` >= 0: `value` is one of the strings
    /// of property `name`.
    fn property_match_string(&self, node: &Fwnode, name: &str, value: &str) -> bool;
    /// `fwnode_find_reference(node, name, index)`.
    fn find_reference(&self, node: &Fwnode, name: &str, index: usize) -> Option<Fwnode>;
    /// `fwnode_get_parent`.
    fn parent(&self, node: &Fwnode) -> Option<Fwnode>;
    /// The node's children in firmware order (`fwnode_for_each_child_node`).
    fn children(&self, node: &Fwnode) -> Vec<Fwnode>;
    /// The child's name within its parent (`fwnode_get_name`).
    fn name(&self, node: &Fwnode) -> String;
    /// `fwnode_device_is_available`; a backend without the notion answers
    /// `true`, as Linux does when the op is missing.
    fn is_available(&self, _node: &Fwnode) -> bool {
        true
    }
    /// Every graph endpoint of `node` (`fwnode_graph_for_each_endpoint`).
    /// The default walks the DT / software-node convention: `port@N`
    /// children, optionally under a `ports` child, and every child of a
    /// port is an endpoint (`software_node_graph_get_next_endpoint`).
    fn graph_endpoints(&self, node: &Fwnode) -> Vec<Fwnode> {
        let mut parent = node.clone();
        if let Some(ports) = self
            .children(node)
            .into_iter()
            .find(|c| self.name(c) == "ports")
        {
            parent = ports;
        }
        let mut out = Vec::new();
        for port in self.children(&parent) {
            if !self.name(&port).starts_with("port@") {
                continue;
            }
            out.extend(self.children(&port));
        }
        out
    }
    /// `fwnode_graph_get_remote_port_parent`: the device node behind the
    /// endpoint's `remote-endpoint` (the remote port's parent, skipping a
    /// `ports` container — `software_node_graph_get_port_parent`).
    fn graph_remote_port_parent(&self, endpoint: &Fwnode) -> Option<Fwnode> {
        let remote = self.find_reference(endpoint, "remote-endpoint", 0)?;
        let port = self.parent(&remote)?;
        let parent = self.parent(&port)?;
        if self.name(&parent) == "ports" {
            self.parent(&parent)
        } else {
            Some(parent)
        }
    }
}

static ACPI_BACKEND: IrqSafeSpinLock<Option<&'static dyn FwnodeBackend>> =
    IrqSafeSpinLock::new(None);
static OF_BACKEND: IrqSafeSpinLock<Option<&'static dyn FwnodeBackend>> = IrqSafeSpinLock::new(None);

/// Install (or clear) the backend serving `kind`; returns the previous one.
/// Software nodes are always served by this module and cannot be replaced.
pub fn install_backend(
    kind: FwnodeKind,
    backend: Option<&'static dyn FwnodeBackend>,
) -> Option<&'static dyn FwnodeBackend> {
    let slot = match kind {
        FwnodeKind::Acpi => &ACPI_BACKEND,
        FwnodeKind::Of => &OF_BACKEND,
        FwnodeKind::Software => return None,
    };
    core::mem::replace(&mut *slot.lock(), backend)
}

fn backend(node: &Fwnode) -> Option<&'static dyn FwnodeBackend> {
    match node.kind() {
        FwnodeKind::Acpi => *ACPI_BACKEND.lock(),
        FwnodeKind::Of => *OF_BACKEND.lock(),
        FwnodeKind::Software => Some(&SOFTWARE),
    }
}

// ── Linux-named accessors ─────────────────────────────────────────

/// `fwnode_property_present`.
pub fn fwnode_property_present(node: &Fwnode, name: &str) -> bool {
    backend(node).is_some_and(|b| b.property_present(node, name))
}

/// `fwnode_property_read_u32`.
pub fn fwnode_property_read_u32(node: &Fwnode, name: &str) -> Option<u32> {
    backend(node)?.property_read_u32(node, name)
}

/// `fwnode_property_read_bool`: a boolean property is true when present.
pub fn fwnode_property_read_bool(node: &Fwnode, name: &str) -> bool {
    fwnode_property_present(node, name)
}

/// `fwnode_device_is_compatible`: `compat` is in the `compatible` list.
pub fn fwnode_device_is_compatible(node: &Fwnode, compat: &str) -> bool {
    backend(node).is_some_and(|b| b.property_match_string(node, "compatible", compat))
}

/// `fwnode_device_is_available`. A node with no backend is unavailable.
pub fn fwnode_device_is_available(node: &Fwnode) -> bool {
    backend(node).is_some_and(|b| b.is_available(node))
}

/// `fwnode_find_reference`.
pub fn fwnode_find_reference(node: &Fwnode, name: &str, index: usize) -> Option<Fwnode> {
    backend(node)?.find_reference(node, name, index)
}

/// `fwnode_get_parent`.
pub fn fwnode_get_parent(node: &Fwnode) -> Option<Fwnode> {
    backend(node)?.parent(node)
}

/// The children of `node`, in firmware order.
pub fn fwnode_children(node: &Fwnode) -> Vec<Fwnode> {
    backend(node).map(|b| b.children(node)).unwrap_or_default()
}

/// The answer of a connection match function (Linux `devcon_match_fn_t`):
/// `None` — not this node; `Some(Ok(_))` — found; `Some(Err(errno))` — the
/// node is the connection but its provider is not there (`-EPROBE_DEFER`).
pub type DevconMatch<T> = Option<Result<T, i64>>;

/// `fwnode_connection_find_match`: graph endpoints of `node` first, each
/// remote port parent that is available being offered to `matcher` with
/// `Some(con_id)`; then every `con_id` reference, offered with `None`.
pub fn fwnode_connection_find_match<T>(
    node: &Fwnode,
    con_id: &str,
    matcher: impl Fn(&Fwnode, Option<&str>) -> DevconMatch<T>,
) -> DevconMatch<T> {
    let b = backend(node)?;
    // fwnode_graph_devcon_matches
    for endpoint in b.graph_endpoints(node) {
        let Some(remote) = b.graph_remote_port_parent(&endpoint) else {
            continue;
        };
        if !fwnode_device_is_available(&remote) {
            continue;
        }
        if let Some(hit) = matcher(&remote, Some(con_id)) {
            return Some(hit);
        }
    }
    // fwnode_devcon_matches
    let mut index = 0;
    while let Some(target) = b.find_reference(node, con_id, index) {
        if let Some(hit) = matcher(&target, None) {
            return Some(hit);
        }
        index += 1;
    }
    None
}

/// `fwnode_connection_find_matches`: every connection `matcher` resolves,
/// up to `max` — graph endpoints first, then `con_id` references, ordered
/// as [`fwnode_connection_find_match`] orders them. The matcher sees the
/// answers so far (Linux hands it the `matches` array as its `data`; the
/// Type-C switch and mux matchers skip a device found twice).
pub fn fwnode_connection_find_matches<T>(
    node: &Fwnode,
    con_id: &str,
    max: usize,
    mut matcher: impl FnMut(&Fwnode, Option<&str>, &[Result<T, i64>]) -> DevconMatch<T>,
) -> Vec<Result<T, i64>> {
    let mut out = Vec::new();
    let Some(b) = backend(node) else {
        return out;
    };
    // fwnode_graph_devcon_matches
    for endpoint in b.graph_endpoints(node) {
        if out.len() >= max {
            return out;
        }
        let Some(remote) = b.graph_remote_port_parent(&endpoint) else {
            continue;
        };
        if !fwnode_device_is_available(&remote) {
            continue;
        }
        if let Some(hit) = matcher(&remote, Some(con_id), &out) {
            out.push(hit);
        }
    }
    // fwnode_devcon_matches
    let mut index = 0;
    while out.len() < max {
        let Some(target) = b.find_reference(node, con_id, index) else {
            break;
        };
        if let Some(hit) = matcher(&target, None, &out) {
            out.push(hit);
        }
        index += 1;
    }
    out
}

/// `fwnode_get_name`: the node's name within its parent (an ACPI device
/// node's NameSeg, `acpi_device_bid`); empty for a node without a backend.
pub fn fwnode_get_name(node: &Fwnode) -> String {
    backend(node).map(|b| b.name(node)).unwrap_or_default()
}

/// `fwnode_property_match_string(node, name, value) >= 0`: `value` is the
/// string property, or one of the strings of the string-array property.
pub fn fwnode_property_match_string(node: &Fwnode, name: &str, value: &str) -> bool {
    backend(node).is_some_and(|b| b.property_match_string(node, name, value))
}

// ── Software nodes ────────────────────────────────────────────────

/// One property value (Linux `struct property_entry` payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropertyValue {
    /// `PROPERTY_ENTRY_BOOL`.
    Bool,
    U32(Vec<u32>),
    String(Vec<String>),
    /// `PROPERTY_ENTRY_REF` / `_REF_ARRAY`.
    Reference(Vec<Fwnode>),
}

/// `struct property_entry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertyEntry {
    pub name: String,
    pub value: PropertyValue,
}

impl PropertyEntry {
    pub fn bool(name: &str) -> Self {
        Self {
            name: name.to_string(),
            value: PropertyValue::Bool,
        }
    }
    pub fn u32(name: &str, v: u32) -> Self {
        Self {
            name: name.to_string(),
            value: PropertyValue::U32(alloc::vec![v]),
        }
    }
    pub fn string(name: &str, v: &str) -> Self {
        Self {
            name: name.to_string(),
            value: PropertyValue::String(alloc::vec![v.to_string()]),
        }
    }
    pub fn reference(name: &str, target: Fwnode) -> Self {
        Self {
            name: name.to_string(),
            value: PropertyValue::Reference(alloc::vec![target]),
        }
    }
}

#[derive(Debug)]
struct Swnode {
    /// The node's identity: its name prefixed by its ancestors' names
    /// (`parent/child`). Names are unique among siblings, as Linux's
    /// kobject names are, so `port@0` may appear under many devices.
    id: String,
    /// The node's own name (`node->name`).
    name: String,
    /// The parent's id.
    parent: Option<String>,
    properties: Vec<PropertyEntry>,
    /// `/sys/kernel/software_nodes/.../<name>` (`swnode->kobj`).
    kobj: TcbArc<Kobject>,
}

static SWNODES: SharedRegistryLock<Vec<Swnode>> = SharedRegistryLock::new(Vec::new());

fn swnode_kset() -> TcbArc<Kobject> {
    // swnode_kset = kset_create_and_add("software_nodes", NULL, kernel_kobj)
    let kernel = get_or_create_child(&get_root(), "kernel");
    get_or_create_child(&kernel, "software_nodes")
}

/// `software_node_register` (`swnode_register`): add a node named `name`
/// under `parent` (a registered software node's [`Fwnode`]) with
/// `properties`, and its `/sys/kernel/software_nodes` kobject. `-EEXIST`
/// for a name its siblings already use; `-EINVAL` for a parent that is not
/// a registered software node.
pub fn software_node_register(
    name: &str,
    parent: Option<&Fwnode>,
    properties: Vec<PropertyEntry>,
) -> Result<Fwnode, i64> {
    let _shared = SharedAllocScope::enter();
    // Its strings may be the caller's own memory.
    let properties = properties.clone();
    if name.is_empty() || name.contains('/') {
        return Err(narf_lib::errno::EINVAL);
    }
    // The kobject is made outside the registry lock (sysfs work does not
    // belong under an IRQ-safe lock); the insert re-checks the name.
    let (id, parent_id, parent_kobj) = match parent {
        Some(Fwnode::Software(p)) => match swnode_kobj(&Fwnode::Software(p.clone())) {
            Some(kobj) => (format!("{p}/{name}"), Some(p.clone()), kobj),
            None => return Err(narf_lib::errno::EINVAL),
        },
        Some(_) => return Err(narf_lib::errno::EINVAL),
        None => (name.to_string(), None, swnode_kset()),
    };
    if SWNODES.lock().iter().any(|n| n.id == id) {
        return Err(narf_lib::errno::EEXIST);
    }
    let kobj = Kobject::new_child(parent_kobj.clone(), name);
    let mut nodes = SWNODES.lock();
    if nodes.iter().any(|n| n.id == id) {
        drop(nodes);
        parent_kobj.remove_child(name);
        return Err(narf_lib::errno::EEXIST);
    }
    nodes.push(Swnode {
        id: id.clone(),
        name: name.to_string(),
        parent: parent_id,
        properties,
        kobj,
    });
    Ok(Fwnode::Software(id))
}

/// `device_create_managed_software_node` / an unnamed `software_node`: a
/// root node named `node<N>`, N the lowest id free (`ida_alloc(&swnode_root_ids)`).
pub fn software_node_register_unnamed(properties: Vec<PropertyEntry>) -> Fwnode {
    let mut id = 0u32;
    loop {
        let name = format!("node{id}");
        match software_node_register(&name, None, properties.clone()) {
            Ok(node) => return node,
            Err(_) => id += 1,
        }
    }
}

/// `software_node_unregister`: drop the node, its descendants and their
/// kobjects.
pub fn software_node_unregister(node: &Fwnode) {
    let Fwnode::Software(id) = node else {
        return;
    };
    let (name, parent_kobj) = {
        let mut nodes = SWNODES.lock();
        let Some(top) = nodes.iter().find(|n| &n.id == id) else {
            return;
        };
        let name = top.name.clone();
        // `None`: a root node, under the kset.
        let parent_kobj = top
            .parent
            .as_ref()
            .map(|p| nodes.iter().find(|n| &n.id == p).map(|n| n.kobj.clone()));
        let prefix = format!("{id}/");
        nodes.retain(|n| &n.id != id && !n.id.starts_with(&prefix));
        (name, parent_kobj)
    };
    match parent_kobj {
        None => {
            swnode_kset().remove_child(&name);
        }
        Some(Some(parent)) => {
            parent.remove_child(&name);
        }
        Some(None) => {}
    }
}

/// `software_node_find_by_name(NULL, name)`: the first registered node
/// with that name.
pub fn software_node_find_by_name(name: &str) -> Option<Fwnode> {
    SWNODES
        .lock()
        .iter()
        .find(|n| n.name == name)
        .map(|n| Fwnode::Software(n.id.clone()))
}

fn swnode_kobj(node: &Fwnode) -> Option<TcbArc<Kobject>> {
    let Fwnode::Software(id) = node else {
        return None;
    };
    SWNODES
        .lock()
        .iter()
        .find(|n| &n.id == id)
        .map(|n| n.kobj.clone())
}

/// `software_node_notify`: the `software_node` link from a device whose
/// firmware node is a software node, and the swnode's link back to the
/// device under the device's name. A non-software node is a no-op.
pub fn software_node_notify(dev: &TcbArc<Kobject>, node: &Fwnode) {
    let Some(sw) = swnode_kobj(node) else {
        return;
    };
    dev.add_symlink("software_node", relative_link(dev, &sw));
    sw.add_symlink(dev.name().to_string(), relative_link(&sw, dev));
}

/// `software_node_notify_remove`.
pub fn software_node_notify_remove(dev: &Kobject, node: &Fwnode) {
    let Some(sw) = swnode_kobj(node) else {
        return;
    };
    dev.remove_symlink("software_node");
    sw.remove_symlink(dev.name());
}

/// The relative symlink target from directory `from` to node `to`, as
/// `sysfs_create_link` writes it (`kernfs_get_target_path`).
pub fn relative_link(from: &Kobject, to: &Kobject) -> String {
    let from_path = from.path();
    let to_path = to.path();
    let from_parts: Vec<&str> = from_path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let to_parts: Vec<&str> = to_path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    // The base kernfs climbs to is a proper ancestor of the target, so a
    // link to an ancestor names it (`../../../0000:00:14.0`), never `../..`.
    let common = from_parts
        .iter()
        .zip(to_parts.iter())
        .take_while(|(a, b)| a == b)
        .count()
        .min(to_parts.len().saturating_sub(1));
    let mut out = String::new();
    for _ in common..from_parts.len() {
        out.push_str("../");
    }
    out.push_str(&to_parts[common..].join("/"));
    out
}

#[doc(hidden)]
pub fn __reset_software_nodes_for_test() {
    let roots: Vec<String> = SWNODES
        .lock()
        .drain(..)
        .filter(|n| n.parent.is_none())
        .map(|n| n.name)
        .collect();
    let kset = swnode_kset();
    for name in roots {
        kset.remove_child(&name);
    }
}

/// The software-node backend (`software_node_ops`).
#[derive(Debug)]
struct SoftwareBackend;
static SOFTWARE: SoftwareBackend = SoftwareBackend;

impl SoftwareBackend {
    fn with<R>(&self, node: &Fwnode, f: impl FnOnce(&Swnode) -> R) -> Option<R> {
        let Fwnode::Software(id) = node else {
            return None;
        };
        SWNODES.lock().iter().find(|n| &n.id == id).map(f)
    }
    fn property(&self, node: &Fwnode, name: &str) -> Option<PropertyValue> {
        self.with(node, |n| {
            n.properties
                .iter()
                .find(|p| p.name == name)
                .map(|p| p.value.clone())
        })?
    }
}

impl FwnodeBackend for SoftwareBackend {
    fn property_present(&self, node: &Fwnode, name: &str) -> bool {
        self.property(node, name).is_some()
    }
    fn property_read_u32(&self, node: &Fwnode, name: &str) -> Option<u32> {
        match self.property(node, name)? {
            PropertyValue::U32(v) => v.first().copied(),
            _ => None,
        }
    }
    fn property_match_string(&self, node: &Fwnode, name: &str, value: &str) -> bool {
        matches!(self.property(node, name), Some(PropertyValue::String(v)) if v.iter().any(|s| s == value))
    }
    fn find_reference(&self, node: &Fwnode, name: &str, index: usize) -> Option<Fwnode> {
        match self.property(node, name)? {
            PropertyValue::Reference(v) => v.get(index).cloned(),
            _ => None,
        }
    }
    fn parent(&self, node: &Fwnode) -> Option<Fwnode> {
        self.with(node, |n| n.parent.clone().map(Fwnode::Software))?
    }
    fn children(&self, node: &Fwnode) -> Vec<Fwnode> {
        let Fwnode::Software(id) = node else {
            return Vec::new();
        };
        SWNODES
            .lock()
            .iter()
            .filter(|n| n.parent.as_deref() == Some(id.as_str()))
            .map(|n| Fwnode::Software(n.id.clone()))
            .collect()
    }
    fn name(&self, node: &Fwnode) -> String {
        self.with(node, |n| n.name.clone()).unwrap_or_default()
    }
}
