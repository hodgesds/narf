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
//! children are the node's child `Device` objects in namespace order
//! plus its `_DSD` hierarchical data subnodes (UUID
//! dbb8e3e6-5886-4ba6-8795-1319f52a966b, Linux
//! `acpi_add_nondev_subnodes`); availability is `_STA` present or
//! functional (no `_STA`: present).
//!
//! Data subnodes — the ACPI graph `port@N` / `endpoint@N` nodes
//! Type-C/DP firmware describes — are named
//! `<device path>#<subnode>/<subnode>` (e.g.
//! `\_SB.PCI0.CAM0#port@0/endpoint@0`): the `#` chain is the
//! hierarchical-data key path under the device, resolved through
//! each level's `Package() { "port@0", "PRT0" }` entry to the
//! target Name object in the device scope, whose value is the
//! subnode's own `_DSD`-shaped package. `remote-endpoint`
//! references (`Package() { \_SB.PCI0.ISP, "port@4", "endpoint@0" }`)
//! resolve to the same encoding, so the default graph walk in
//! `narf_drivers_extcon::fwnode` serves ACPI endpoints exactly as
//! it serves DT/software-node ones (#3719/#3523).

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

/// The `_DSD` hierarchical-data-extension UUID
/// (dbb8e3e6-5886-4ba6-8795-1319f52a966b), in ACPI buffer byte order.
pub const HIERARCHICAL_DATA_UUID: [u8; 16] = [
    0xe6, 0xe3, 0xb8, 0xdb, 0x86, 0x58, 0x4b, 0x4a, 0x87, 0x95, 0x13, 0x19, 0xf5, 0x2a, 0x96, 0x6b,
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

/// The `(key, target-name)` pairs of every hierarchical-data
/// package in a `_DSD`-shaped value: `Package() { "port@0",
/// "PRT0" }` entries (Linux `acpi_add_nondev_subnodes`).
/// Malformed entries are skipped.
pub fn dsd_data_subnodes(dsd: &Value) -> Vec<(String, String)> {
    let Value::Package(dsd) = dsd else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pair in dsd.chunks_exact(2) {
        let (Value::Buffer(uuid), Value::Package(entries)) = (&pair[0], &pair[1]) else {
            continue;
        };
        if uuid.as_slice() != HIERARCHICAL_DATA_UUID {
            continue;
        }
        for entry in entries {
            if let Value::Package(kv) = entry {
                if let [Value::String(key), Value::String(target)] = kv.as_slice() {
                    out.push((key.clone(), target.clone()));
                }
            }
        }
    }
    out
}

/// Split a node id into its device path and data-subnode chain
/// (`\_SB.PCI0.CAM0#port@0/endpoint@0` → device + two keys).
fn split_node(id: &str) -> (&str, Vec<&str>) {
    match id.split_once('#') {
        Some((device, chain)) => (device, chain.split('/').filter(|k| !k.is_empty()).collect()),
        None => (id, Vec::new()),
    }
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
    /// The `_DSD`-shaped package backing `node`: the device's
    /// `_DSD`, or a data subnode's target Name object reached by
    /// walking the hierarchical entries level by level. Target
    /// names resolve in the device scope, as firmware declares
    /// them (`Name (PRT0, ...)` / `Name (EP00, ...)` under the
    /// device). References inside packages survive evaluation
    /// as path strings (`evaluate_object_with_references`).
    fn package(&self, node: &Fwnode) -> Option<Value> {
        let Fwnode::Acpi(id) = node else {
            return None;
        };
        let (device, chain) = split_node(id);
        let mut package =
            narf_aml::eval::evaluate_object_with_references(&format!("{device}._DSD"), &[]).ok()?;
        for key in chain {
            let (_, target) = dsd_data_subnodes(&package)
                .into_iter()
                .find(|(k, _)| k == key)?;
            let path = if target.starts_with('\\') {
                target
            } else {
                format!("{device}.{target}")
            };
            package = narf_aml::eval::evaluate_object_with_references(&path, &[]).ok()?;
        }
        Some(package)
    }
    fn properties(&self, node: &Fwnode) -> Vec<(String, Value)> {
        self.package(node)
            .map(|package| dsd_device_properties(&package))
            .unwrap_or_default()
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
    /// One reference property element: a device name, or a graph
    /// reference package `Package() { device, "port@X",
    /// "endpoint@Y" }` (Linux `acpi_fwnode_get_reference_args`
    /// with data-node indices). The graph form is validated by
    /// walking the remote device's subnode chain, so a stale
    /// key never invents an endpoint.
    fn reference(&self, scope: &str, value: &Value) -> Option<Fwnode> {
        match value {
            Value::String(name) => self.resolve(scope, name).map(Fwnode::Acpi),
            Value::Package(items) => {
                let (first, keys) = items.split_first()?;
                let Value::String(device) = first else {
                    return None;
                };
                let device = self.resolve(scope, device)?;
                let mut id = device;
                for key in keys {
                    let Value::String(key) = key else {
                        return None;
                    };
                    id = if id.contains('#') {
                        format!("{id}/{key}")
                    } else {
                        format!("{id}#{key}")
                    };
                    // The subnode must exist in firmware.
                    self.package(&Fwnode::Acpi(id.clone()))?;
                }
                Some(Fwnode::Acpi(id))
            }
            _ => None,
        }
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
        let Fwnode::Acpi(id) = node else {
            return None;
        };
        let (scope, _) = split_node(id);
        let scope = scope.to_string();
        let value = self.property(node, name)?;
        // A package whose second element is a data-node key is
        // one graph reference; any other package is a list of
        // references (Linux property reference arrays).
        let refs: Vec<Fwnode> = match &value {
            Value::Package(items) if !matches!(items.get(1), Some(Value::String(k)) if k.contains('@')) => {
                items
                    .iter()
                    .filter_map(|item| self.reference(&scope, item))
                    .collect()
            }
            _ => self.reference(&scope, &value).into_iter().collect(),
        };
        refs.into_iter().nth(index)
    }
    fn parent(&self, node: &Fwnode) -> Option<Fwnode> {
        let Fwnode::Acpi(id) = node else {
            return None;
        };
        let (device, chain) = split_node(id);
        if chain.is_empty() {
            return acpi_parent(device).map(Fwnode::Acpi);
        }
        if chain.len() == 1 {
            return Some(Fwnode::Acpi(device.to_string()));
        }
        Some(Fwnode::Acpi(format!(
            "{device}#{}",
            chain[..chain.len() - 1].join("/")
        )))
    }
    fn children(&self, node: &Fwnode) -> Vec<Fwnode> {
        let Fwnode::Acpi(id) = node else {
            return Vec::new();
        };
        let (device, chain) = split_node(id);
        let mut out = Vec::new();
        if chain.is_empty() {
            out.extend(
                narf_aml::list_all_device_paths()
                    .into_iter()
                    .filter(|p| acpi_parent(p).as_deref() == Some(device))
                    .map(Fwnode::Acpi),
            );
        }
        if let Some(package) = self.package(node) {
            for (key, _) in dsd_data_subnodes(&package) {
                out.push(Fwnode::Acpi(if chain.is_empty() {
                    format!("{device}#{key}")
                } else {
                    format!("{id}/{key}")
                }));
            }
        }
        out
    }
    fn name(&self, node: &Fwnode) -> String {
        let (_, chain) = split_node(node.id());
        match chain.last() {
            Some(key) => key.to_string(),
            None => acpi_name(node.id()).to_string(),
        }
    }
    fn is_available(&self, node: &Fwnode) -> bool {
        // acpi_device_is_present: present or functional. A data
        // subnode shares its device's availability.
        let (device, _) = split_node(node.id());
        narf_aml::device_status(device).is_ok_and(|sta| sta & 0x9 != 0)
    }
    // graph_endpoints: the trait default walks `port@N` children
    // (now served from hierarchical data) and their endpoint
    // children, as Linux `acpi_graph_get_next_endpoint` does.
}

/// Serve ACPI firmware nodes from the parsed namespace.
pub fn install() {
    install_backend(FwnodeKind::Acpi, Some(&ACPI));
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn dsd(entries: Vec<Value>, subnodes: Vec<Value>) -> Value {
        Value::Package(vec![
            Value::Buffer(DEVICE_PROPERTIES_UUID.to_vec()),
            Value::Package(entries),
            Value::Buffer(HIERARCHICAL_DATA_UUID.to_vec()),
            Value::Package(subnodes),
        ])
    }
    fn kv(key: &str, value: Value) -> Value {
        Value::Package(vec![Value::String(String::from(key)), value])
    }

    fn acpi_dsd_hierarchical_subnodes_parse() -> TestResult {
        // The Linux graph.rst CAM0 example shape: device _DSD
        // with port@0 -> PRT0, endpoint remote-endpoint package.
        let device = dsd(
            vec![kv(
                "compatible",
                Value::Package(vec![Value::String(String::from("nokia,smia"))]),
            )],
            vec![kv("port@0", Value::String(String::from("PRT0")))],
        );
        if dsd_data_subnodes(&device) != vec![(String::from("port@0"), String::from("PRT0"))]
            || dsd_device_properties(&device).len() != 1
        {
            return TestResult::Fail("usbpd: _DSD hierarchical parse mismatch");
        }
        let endpoint = dsd(
            vec![
                kv("reg", Value::Integer(0)),
                kv(
                    "remote-endpoint",
                    Value::Package(vec![
                        Value::String(String::from("\\_SB.PCI0.ISP")),
                        Value::String(String::from("port@4")),
                        Value::String(String::from("endpoint@0")),
                    ]),
                ),
            ],
            Vec::new(),
        );
        let props = dsd_device_properties(&endpoint);
        let remote = props.iter().find(|(k, _)| k == "remote-endpoint");
        if !matches!(remote, Some((_, Value::Package(items))) if items.len() == 3)
            || !dsd_data_subnodes(&endpoint).is_empty()
        {
            return TestResult::Fail("usbpd: endpoint _DSD parse mismatch");
        }
        // Node-id encoding round-trips device + chain.
        let (dev, chain) = split_node("\\_SB.PCI0.CAM0#port@0/endpoint@0");
        if dev != "\\_SB.PCI0.CAM0" || chain != vec!["port@0", "endpoint@0"] {
            return TestResult::Fail("usbpd: data-subnode id split mismatch");
        }
        let (dev, chain) = split_node("\\_SB.PCI0.CAM0");
        if dev != "\\_SB.PCI0.CAM0" || !chain.is_empty() {
            return TestResult::Fail("usbpd: device id split mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usbpd/fwnode_acpi",
        acpi_dsd_hierarchical_subnodes_parse
    );
}
