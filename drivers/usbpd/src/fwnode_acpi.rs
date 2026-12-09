// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI firmware nodes for `narf_drivers_extcon::fwnode`.
//!
//! Linux ref: `drivers/acpi/property.c` (`acpi_fwnode_ops`:
//! `acpi_extract_properties` for the device-properties `_DSD` package,
//! `acpi_fwnode_get_reference_args`, `acpi_get_next_subnode`,
//! `acpi_node_get_parent`) and `acpi_device_is_present`.
//!
//! A node is an ACPI namespace path. Properties come from the `_DSD`
//! device-properties package (UUID daffd814-6eba-4d8c-8a91-bc9bbf4aa301);
//! children are the node's child `Device` objects in namespace order;
//! availability is `_STA` present or functional (no `_STA`: present).
//!
//! LINUX-GAP: `_DSD` hierarchical data extension nodes (UUID
//! dbb8e3e6-5886-4ba6-8795-1319f52a966b) are not parsed, so ACPI data
//! subnodes — and with them ACPI graph endpoints (`port@N` /
//! `endpoint@N` data nodes and `remote-endpoint` references) — are not
//! served; references to `Device` objects are.

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use narf_aml::Value;
use narf_drivers_extcon::fwnode::{install_backend, Fwnode, FwnodeBackend, FwnodeKind};

/// The `_DSD` device-properties UUID, in ACPI buffer byte order.
pub const DEVICE_PROPERTIES_UUID: [u8; 16] = [
    0x14, 0xd8, 0xff, 0xda, 0xba, 0x6e, 0x8c, 0x4d, 0x8a, 0x91, 0xbc, 0x9b, 0xbf, 0x4a, 0xa3, 0x01,
];

/// `acpi_extract_properties`: the `(name, value)` pairs of every
/// device-properties package in a `_DSD` value. Malformed entries are
/// skipped, as `acpi_properties_format_valid` rejects them.
pub fn dsd_device_properties(dsd: &Value) -> Vec<(String, Value)> {
    let Value::Package(dsd) = dsd else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pair in dsd.chunks_exact(2) {
        let (Value::Buffer(uuid), Value::Package(props)) = (&pair[0], &pair[1]) else {
            continue;
        };
        if uuid.as_slice() != DEVICE_PROPERTIES_UUID {
            continue;
        }
        for prop in props {
            if let Value::Package(kv) = prop {
                if let [Value::String(key), value] = kv.as_slice() {
                    out.push((key.clone(), value.clone()));
                }
            }
        }
    }
    out
}

/// The parent scope of an absolute namespace path (`\_SB.PCI0` → `\_SB`,
/// `\_SB` → `\`).
pub fn acpi_parent(path: &str) -> Option<String> {
    if path == "\\" || !path.starts_with('\\') {
        return None;
    }
    Some(match path.rsplit_once('.') {
        Some((parent, _)) => parent.to_string(),
        None => "\\".to_string(),
    })
}

/// A path's last NameSeg.
fn acpi_name(path: &str) -> &str {
    path.rsplit(['.', '\\']).next().unwrap_or(path)
}

#[derive(Debug)]
struct AcpiBackend;
static ACPI: AcpiBackend = AcpiBackend;

impl AcpiBackend {
    fn properties(&self, node: &Fwnode) -> Vec<(String, Value)> {
        let Fwnode::Acpi(path) = node else {
            return Vec::new();
        };
        match narf_aml::eval::evaluate_object(&format!("{path}._DSD"), &[]) {
            Ok(dsd) => dsd_device_properties(&dsd),
            Err(_) => Vec::new(),
        }
    }
    fn property(&self, node: &Fwnode, name: &str) -> Option<Value> {
        self.properties(node)
            .into_iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
    }
    /// A reference element: a `Device` named by an absolute path, or by a
    /// name resolved from `scope` outward (ACPI's search rules).
    fn resolve(&self, scope: &str, name: &str) -> Option<String> {
        let is_device =
            |p: &str| narf_aml::find_node(p).is_some_and(|n| n.kind == narf_aml::NodeKind::Device);
        if name.starts_with('\\') {
            return is_device(name).then(|| name.to_string());
        }
        let mut scope = Some(scope.to_string());
        while let Some(s) = scope {
            let candidate = if s == "\\" {
                format!("\\{name}")
            } else {
                format!("{s}.{name}")
            };
            if is_device(&candidate) {
                return Some(candidate);
            }
            scope = acpi_parent(&s);
        }
        None
    }
}

impl FwnodeBackend for AcpiBackend {
    fn property_present(&self, node: &Fwnode, name: &str) -> bool {
        self.property(node, name).is_some()
    }
    fn property_read_u32(&self, node: &Fwnode, name: &str) -> Option<u32> {
        let v = match self.property(node, name)? {
            Value::Integer(v) => v,
            Value::Package(items) => match items.first()? {
                Value::Integer(v) => *v,
                _ => return None,
            },
            _ => return None,
        };
        u32::try_from(v).ok()
    }
    fn property_match_string(&self, node: &Fwnode, name: &str, value: &str) -> bool {
        match self.property(node, name) {
            Some(Value::String(s)) => s == value,
            Some(Value::Package(items)) => items
                .iter()
                .any(|v| matches!(v, Value::String(s) if s == value)),
            _ => false,
        }
    }
    fn find_reference(&self, node: &Fwnode, name: &str, index: usize) -> Option<Fwnode> {
        let Fwnode::Acpi(scope) = node else {
            return None;
        };
        let refs: Vec<String> = match self.property(node, name)? {
            Value::String(s) => self.resolve(scope, &s).into_iter().collect(),
            Value::Package(items) => items
                .iter()
                .filter_map(|v| match v {
                    Value::String(s) => self.resolve(scope, s),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        refs.into_iter().nth(index).map(Fwnode::Acpi)
    }
    fn parent(&self, node: &Fwnode) -> Option<Fwnode> {
        let Fwnode::Acpi(path) = node else {
            return None;
        };
        acpi_parent(path).map(Fwnode::Acpi)
    }
    fn children(&self, node: &Fwnode) -> Vec<Fwnode> {
        let Fwnode::Acpi(path) = node else {
            return Vec::new();
        };
        narf_aml::list_all_device_paths()
            .into_iter()
            .filter(|p| acpi_parent(p).as_deref() == Some(path.as_str()))
            .map(Fwnode::Acpi)
            .collect()
    }
    fn name(&self, node: &Fwnode) -> String {
        acpi_name(node.id()).to_string()
    }
    fn is_available(&self, node: &Fwnode) -> bool {
        // acpi_device_is_present: present or functional.
        narf_aml::device_status(node.id()).is_ok_and(|sta| sta & 0x9 != 0)
    }
    fn graph_endpoints(&self, _node: &Fwnode) -> Vec<Fwnode> {
        // LINUX-GAP: ACPI graphs live in _DSD data subnodes (module doc).
        Vec::new()
    }
}

/// Serve ACPI firmware nodes from the parsed namespace.
pub fn install() {
    install_backend(FwnodeKind::Acpi, Some(&ACPI));
}
