// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux ACPI device enumeration: drivers/acpi/scan.c (acpi_bus_scan,
// acpi_bus_check_add, acpi_scan_check_dep, acpi_scan_add_dep,
// acpi_scan_postponed, acpi_add_single_object, acpi_init_device_object,
// acpi_find_parent_acpi_dev, acpi_set_pnp_ids, acpi_is_video_device,
// acpi_bay_match, acpi_dock_match, acpi_device_add, acpi_device_set_name,
// acpi_bus_get_power_flags, acpi_bus_init_power_state,
// acpi_bus_get_wakeup_device_flags,
// acpi_bus_extract_wakeup_device_power_package, acpi_wakeup_gpe_init,
// acpi_bus_scan_fixed), drivers/acpi/power.c (acpi_extract_power_resources,
// acpi_add_power_resource), drivers/acpi/bus.c (acpi_bus_get_status),
// drivers/acpi/glue.c (acpi_find_child_device, find_child_checks,
// check_one_child), drivers/acpi/pci_root.c (acpi_pci_root_add) and ACPICA
// (utids.c acpi_ut_execute_HID / _UID / _CID / _CLS, exutils.c
// acpi_ex_eisa_id_to_string / acpi_ex_pci_cls_to_string, nsrepair2.c
// acpi_ns_repair_HID, nsxfname.c acpi_get_object_info, utglobal.c
// acpi_gbl_pre_defined_names, nsalloc.c acpi_ns_install_node).
// Linux kernel credits: see LICENSES.md.

//! The ACPI device objects (`struct acpi_device`) Linux creates from the
//! namespace, named and parented the way `acpi_bus_scan` names and parents
//! them.
//!
//! [`acpi_bus_scan`] walks the namespace once, depth first, children in
//! creation order (ACPICA appends a new node to its parent's child list,
//! `acpi_ns_install_node`), after the predefined `\_GPE`, `\_PR_`, `\_SB_`,
//! `\_SI_` and `\_TZ_` root children. The root becomes `LNXSYSTM`; every
//! `Device`, `Processor` and `ThermalZone` object becomes a device, and
//! every `PowerResource` one when the walk reaches it or, earlier, when a
//! device's `_PRx` / `_PRW` references it. A device whose `_DEP` names a
//! supplier is postponed, with its subtree, to the second pass
//! (`acpi_scan_postponed`); the fixed-feature power and sleep buttons the
//! FADT describes come last. Each device is named `<first ID>:<instance>`,
//! the instance counting earlier devices with the same first ID
//! (`acpi_device_set_name`, `"%s:%02x"`), and parented on the nearest
//! namespace ancestor that already is a device at the time it is created.
//!
//! Every identification object (`_HID`, `_CID`, `_CLS`, `_UID`, `_ADR`,
//! `_STA`, `_STR`, `_SUN`, `_HRV`) is evaluated once, here, with the strict
//! evaluator (the compatible one where the strict one refuses a scalar
//! object), and recorded: readers of [`AcpiDevice`] never run AML. The
//! scan does what Linux's does to *find* devices and nothing it does to
//! *configure* them: no `_ON` for a power resource whose `_STA` fails, no
//! `_DSW` / `_PSW`, no `acpi_bus_init_power`.
//!
//! Not modelled: the DMI-matched `_STA` overrides
//! (`acpi_device_override_status`), the IBM SMBus quirk ID (`SMBUSIBM`),
//! the SPCR UART hidden under an STAO table, the ECDT-only EC device and
//! devices that tables loaded at run time add (Linux rescans on
//! `ACPI_TABLE_EVENT_LOAD`).

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::SharedRegistryLock;

use crate::{AmlNode, NameValue, NodeKind, Value};

/// `ACPI_SYSTEM_HID`: the namespace root.
pub const ACPI_SYSTEM_HID: &str = "LNXSYSTM";
/// `ACPI_BUS_HID`: `\_SB_` and `\_TZ_` without IDs of their own.
pub const ACPI_BUS_HID: &str = "LNXSYBUS";
/// `ACPI_POWER_HID`.
pub const ACPI_POWER_HID: &str = "LNXPOWER";
/// `ACPI_PROCESSOR_OBJECT_HID`: a `Processor` object.
pub const ACPI_PROCESSOR_OBJECT_HID: &str = "LNXCPU";
/// `ACPI_THERMAL_HID`.
pub const ACPI_THERMAL_HID: &str = "LNXTHERM";
/// `ACPI_BUTTON_HID_POWERF`: the fixed-feature power button.
pub const ACPI_BUTTON_HID_POWERF: &str = "LNXPWRBN";
/// `ACPI_BUTTON_HID_SLEEPF`: the fixed-feature sleep button.
pub const ACPI_BUTTON_HID_SLEEPF: &str = "LNXSLPBN";
/// `ACPI_VIDEO_HID`.
pub const ACPI_VIDEO_HID: &str = "LNXVIDEO";
/// `ACPI_BAY_HID`.
pub const ACPI_BAY_HID: &str = "LNXIOBAY";
/// `ACPI_DOCK_HID`.
pub const ACPI_DOCK_HID: &str = "LNXDOCK";
/// `dummy_hid`: the name stem of a device without IDs.
pub const DUMMY_HID: &str = "device";
/// `ACPI_DT_NAMESPACE_HID`, left out of the PNP modalias.
pub const ACPI_DT_NAMESPACE_HID: &str = "PRP0001";

/// `ACPI_STA_DEFAULT`: present, enabled, shown, functioning.
pub const ACPI_STA_DEFAULT: u64 = 0x0f;
const ACPI_STA_DEVICE_PRESENT: u64 = 0x01;
const ACPI_STA_DEVICE_FUNCTIONING: u64 = 0x08;

/// `ACPI_FADT_POWER_BUTTON`: the power button is a control-method device.
pub const ACPI_FADT_POWER_BUTTON: u32 = 1 << 4;
/// `ACPI_FADT_SLEEP_BUTTON`: the sleep button is a control-method device.
pub const ACPI_FADT_SLEEP_BUTTON: u32 = 1 << 5;
/// `ACPI_FADT_HW_REDUCED`: no fixed-feature hardware.
pub const ACPI_FADT_HW_REDUCED: u32 = 1 << 20;

/// `acpi_ignore_dep_ids`: `_DEP` suppliers that never postpone a consumer.
const IGNORE_DEP_IDS: [&str; 3] = ["PNP0D80", "INT33BD", "LATT2021"];
/// `root_device_ids` of the PCI root scan handler.
const PCI_ROOT_ID: &str = "PNP0A03";

/// Objects whose package elements are object references.
const REFERENCE_PACKAGES: [&str; 6] = ["_DEP", "_PR0", "_PR1", "_PR2", "_PR3", "_PRW"];

const ROOT: &str = "\\";
/// `acpi_gbl_pre_defined_names` that are namespace containers, in the
/// order ACPICA creates them; `\_SB_` and `\_TZ_` are `Device` objects.
const PREDEFINED: [&str; 5] = ["\\_GPE", "\\_PR", "\\_SB", "\\_SI", "\\_TZ"];
const PREDEFINED_DEVICES: [&str; 2] = ["\\_SB", "\\_TZ"];

/// `acpi_device->device_type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BusType {
    Device,
    Power,
    Processor,
    Thermal,
    PowerButton,
    SleepButton,
}

/// An optional object as the enumeration found it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evaluated<T> {
    /// The object does not exist (`acpi_has_method` false).
    Absent,
    /// It exists but its evaluation failed or returned the wrong type.
    Failed,
    Value(T),
}

impl<T> Evaluated<T> {
    /// `acpi_has_method(handle, name)`.
    pub fn exists(&self) -> bool {
        !matches!(self, Self::Absent)
    }

    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Value(v) => Some(v),
            _ => None,
        }
    }
}

/// One `struct acpi_device`, as enumerated.
#[derive(Clone, Debug)]
pub struct AcpiDevice {
    /// `dev_name(&adev->dev)`.
    pub name: String,
    /// The parent device's index in the scan (`adev->dev.parent`); `None`
    /// for the root.
    pub parent: Option<usize>,
    /// The namespace object (`adev->handle`, NARF's path form: `\_SB.PCI0`);
    /// `None` for the fixed-feature buttons.
    pub handle: Option<String>,
    pub bus_type: BusType,
    /// `pnp.ids`, in order: `_HID`, each `_CID`, `_CLS`, then the
    /// synthetic `LNX*` ID.
    pub ids: Vec<String>,
    /// `pnp.type.platform_id`: a valid `_HID` (or a thermal zone).
    pub platform_id: bool,
    /// `pnp.type.backlight`: an ACPI video device.
    pub backlight: bool,
    /// `pnp.bus_address` when `pnp.type.bus_address` (`_ADR`).
    pub adr: Option<u64>,
    /// `pnp.unique_id` (`_UID`).
    pub uid: Option<String>,
    /// `_CID` as `cid_show` lists it (`Failed`: the file is empty).
    pub cid: Evaluated<Vec<String>>,
    /// `adev->status` (`acpi_bus_get_status`): `_STA`, [`ACPI_STA_DEFAULT`]
    /// without one, 0 when it fails.
    pub status: u64,
    /// `_STA` as evaluated at enumeration (`status_show`).
    ///
    /// LINUX-GAP: `status_show` evaluates `_STA` on every read. NARF's
    /// AML evaluation can wait on AML Mutexes and Embedded Controller
    /// transactions and is not run from a sysfs read, so the file shows
    /// this value.
    pub sta: Evaluated<u64>,
    /// `_STR`, converted from UTF-16LE (`description_show`).
    pub description: Evaluated<String>,
    /// `_SUN` (`sun_show`).
    pub sun: Evaluated<u64>,
    /// `_HRV` (`hrv_show`).
    pub hrv: Evaluated<u64>,
    /// `_EJ0` exists (the `eject` file).
    pub ejectable: bool,
    /// `flags.power_manageable`: `_PS0` or `_PR0` exists.
    pub power_manageable: bool,
    /// `power.flags.power_resources`: the D0 power-resource list is
    /// populated.
    pub has_power_resources: bool,
    /// `power.states[D0..=D3hot].resources`, as indices of the resources'
    /// devices (filled only with [`Self::has_power_resources`]).
    pub power_resources: [Vec<usize>; 4],
    /// `wakeup.resources` when `wakeup.flags.valid`: the power resources
    /// `_PRW` lists, for a device whose wake GPE exists.
    pub wakeup_resources: Option<Vec<usize>>,
    /// The `(_SEG, _BBN)` a PCI root (`PNP0A03`) reports.
    ///
    /// LINUX-GAP: `acpi_pci_root_add` takes the root bus from the `_CRS`
    /// bus-number range first; NARF uses `_BBN`, as its PCI ACPI companion
    /// matching does.
    pub pci_root: Option<(u16, u8)>,
    /// `acpi_get_pxm(handle)` of a PCI root: the `_PXM` of the root or of
    /// its nearest ancestor that has one (`pci_acpi_scan_root` →
    /// `acpi_get_node`).
    pub pxm: Option<u32>,
}

impl AcpiDevice {
    fn new(bus_type: BusType, handle: Option<&str>, parent: Option<usize>) -> Self {
        Self {
            name: String::new(),
            parent,
            handle: handle.map(String::from),
            bus_type,
            ids: Vec::new(),
            platform_id: false,
            backlight: false,
            adr: None,
            uid: None,
            cid: Evaluated::Absent,
            status: ACPI_STA_DEFAULT,
            sta: Evaluated::Absent,
            description: Evaluated::Absent,
            sun: Evaluated::Absent,
            hrv: Evaluated::Absent,
            ejectable: false,
            power_manageable: false,
            has_power_resources: false,
            power_resources: Default::default(),
            wakeup_resources: None,
            pci_root: None,
            pxm: None,
        }
    }

    /// `acpi_device_is_present`: present or functioning.
    pub fn present(&self) -> bool {
        self.status & (ACPI_STA_DEVICE_PRESENT | ACPI_STA_DEVICE_FUNCTIONING) != 0
    }

    /// `acpi_device_hid`: the first ID, or `device`.
    pub fn hid(&self) -> &str {
        self.ids.first().map_or(DUMMY_HID, String::as_str)
    }

    /// `create_pnp_modalias`: `acpi:` and each ID but `PRP0001` followed by
    /// `:`; empty for a device that is not present or has no such ID.
    pub fn pnp_modalias(&self) -> String {
        if !self.present() {
            return String::new();
        }
        let ids: Vec<&String> = self
            .ids
            .iter()
            .filter(|id| id.as_str() != ACPI_DT_NAMESPACE_HID)
            .collect();
        if ids.is_empty() {
            return String::new();
        }
        let mut s = String::from("acpi:");
        for id in ids {
            s.push_str(id);
            s.push(':');
        }
        s
    }

    /// The object's `ACPI_FULL_PATHNAME` (`path_show`).
    pub fn path(&self) -> Option<String> {
        self.handle.as_deref().map(acpi_full_pathname)
    }
}

/// `acpi_get_name(handle, ACPI_FULL_PATHNAME)`: every segment padded back
/// to its four characters (`\_SB_.PCI0.LPCB.EC0_`); NARF's namespace
/// stores segments without the trailing `_` padding.
pub fn acpi_full_pathname(handle: &str) -> String {
    let rest = handle.strip_prefix('\\').unwrap_or(handle);
    let mut out = String::from(ROOT);
    for (i, seg) in rest.split('.').filter(|s| !s.is_empty()).enumerate() {
        if i > 0 {
            out.push('.');
        }
        out.push_str(seg);
        for _ in seg.len()..4 {
            out.push('_');
        }
    }
    out
}

/// `acpi_device_bid` of the device of namespace object `handle`
/// (`acpi_device_get_busid`): `ACPI` for the root, otherwise the object's
/// NameSeg with up to two trailing `_` dropped (`EC0_` → `EC0`, `AC__` →
/// `AC`, `A___` → `A_`). The fixed-feature buttons (`PWRF`, `SLPF`) have
/// no handle.
pub fn acpi_device_bid(handle: &str) -> String {
    let rest = handle.strip_prefix('\\').unwrap_or(handle);
    let Some(seg) = rest.rsplit('.').find(|s| !s.is_empty()) else {
        return String::from("ACPI");
    };
    let mut bid: Vec<u8> = seg.bytes().take(4).collect();
    bid.resize(4, b'_');
    for i in (2..=3).rev() {
        if bid[i] != b'_' {
            break;
        }
        bid.truncate(i);
    }
    bid.into_iter().map(char::from).collect()
}

/// `acpi_ex_eisa_id_to_string`: the 32-bit compressed EISA ID (higher
/// bits are dropped) as three letters and four upper-case hex digits.
pub fn eisa_id_to_string(compressed: u64) -> String {
    let swapped = (compressed as u32).swap_bytes();
    let letter = |shift: u32| char::from(0x40 + ((swapped >> shift) & 0x1f) as u8);
    let hex = |shift: u32| char::from(b"0123456789ABCDEF"[((swapped >> shift) & 0xf) as usize]);
    [
        letter(26),
        letter(21),
        letter(16),
        hex(12),
        hex(8),
        hex(4),
        hex(0),
    ]
    .iter()
    .collect()
}

/// A C string's bytes up to its first NUL (`strcpy`).
fn c_str(s: &str) -> &str {
    s.split('\0').next().unwrap_or("")
}

/// `acpi_ns_repair_HID`: one leading `*` dropped, upper-cased.
fn repair_id(s: &str) -> String {
    let s = c_str(s);
    if s.is_empty() {
        return String::new();
    }
    s.strip_prefix('*').unwrap_or(s).to_ascii_uppercase()
}

/// `acpi_ut_execute_HID` (and a `_CID` element): an EISA ID integer or a
/// repaired string.
fn pnp_id(v: &Value) -> Option<String> {
    match v {
        Value::Integer(id) => Some(eisa_id_to_string(*id)),
        Value::String(s) => Some(repair_id(s)),
        _ => None,
    }
}

/// `acpi_ut_execute_CID`: one ID or a package of them, every element an
/// integer or a string.
fn cid_list(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::Package(items) => items.iter().map(pnp_id).collect(),
        other => pnp_id(other).map(|id| alloc::vec![id]),
    }
}

/// `acpi_ut_execute_UID`: an integer in decimal or the string.
fn unique_id(v: &Value) -> Option<String> {
    match v {
        Value::Integer(n) => Some(format!("{n}")),
        Value::String(s) => Some(String::from(c_str(s))),
        _ => None,
    }
}

/// `acpi_ut_execute_CLS` + `acpi_ex_pci_cls_to_string`: the first three
/// integer elements of the package as six upper-case hex digits.
fn class_code(v: &Value) -> Option<String> {
    let Value::Package(items) = v else {
        return None;
    };
    let mut code = [0u8; 3];
    for (slot, item) in code.iter_mut().zip(items.iter()) {
        if let Value::Integer(n) = item {
            *slot = *n as u8;
        }
    }
    Some(format!("{:02X}{:02X}{:02X}", code[0], code[1], code[2]))
}

/// `utf16s_to_utf8s(…, UTF16_LITTLE_ENDIAN, buf, PAGE_SIZE - 1)` over the
/// `_STR` buffer: up to the first NUL, unpaired surrogates dropped,
/// stopping before a character that no longer fits. Linux passes the
/// buffer's byte length as its unit count; NARF never reads past the
/// buffer.
pub fn utf16le_description(buf: &[u8]) -> String {
    const MAX: usize = 4096 - 1;
    let units = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0);
    let mut out = String::new();
    for c in char::decode_utf16(units).filter_map(Result::ok) {
        if out.len() + c.len_utf8() > MAX {
            break;
        }
        out.push(c);
    }
    out
}

fn parent_of(path: &str) -> &str {
    match path.rsplit_once('.') {
        Some((parent, _)) => parent,
        None => ROOT,
    }
}

fn child_path(parent: &str, name: &str) -> String {
    if parent == ROOT {
        format!("\\{name}")
    } else {
        format!("{parent}.{name}")
    }
}

/// One namespace object of the snapshot.
#[derive(Debug)]
struct Entry {
    path: String,
    /// The object's type; `None` for a container known only from `Scope`.
    kind: Option<NodeKind>,
    value: Option<NameValue>,
    children: Vec<usize>,
}

/// The namespace as a tree, children in creation order.
#[derive(Debug)]
struct Ns {
    entries: Vec<Entry>,
    by_path: BTreeMap<String, usize>,
}

impl Ns {
    fn new(nodes: &[AmlNode]) -> Self {
        let mut ns = Self {
            entries: alloc::vec![Entry {
                path: String::from(ROOT),
                kind: None,
                value: None,
                children: Vec::new(),
            }],
            by_path: BTreeMap::new(),
        };
        ns.by_path.insert(String::from(ROOT), 0);
        for path in PREDEFINED {
            ns.ensure(path);
        }
        for node in nodes {
            let i = ns.ensure(&node.path);
            let entry = &mut ns.entries[i];
            if entry.kind.is_none() && node.kind != NodeKind::Scope {
                entry.kind = Some(node.kind);
                entry.value = node.value.clone();
            }
        }
        ns
    }

    /// The entry for `path`, creating it (and any missing ancestor) as the
    /// last child of its parent.
    fn ensure(&mut self, path: &str) -> usize {
        if let Some(&i) = self.by_path.get(path) {
            return i;
        }
        if path == ROOT || path.is_empty() {
            return 0;
        }
        let parent = self.ensure(parent_of(path));
        let i = self.entries.len();
        self.entries.push(Entry {
            path: String::from(path),
            kind: None,
            value: None,
            children: Vec::new(),
        });
        self.entries[parent].children.push(i);
        self.by_path.insert(String::from(path), i);
        i
    }

    fn exists(&self, path: &str) -> bool {
        self.by_path.contains_key(path)
    }

    /// `acpi_has_method(handle, name)`.
    fn has(&self, handle: &str, name: &str) -> bool {
        self.exists(&child_path(handle, name))
    }

    fn kind(&self, path: &str) -> Option<NodeKind> {
        let i = *self.by_path.get(path)?;
        if PREDEFINED_DEVICES.contains(&path) {
            return Some(NodeKind::Device);
        }
        self.entries[i].kind
    }

    /// Evaluate `name` under `handle`.
    fn eval(&self, handle: &str, name: &str) -> Evaluated<Value> {
        let path = child_path(handle, name);
        let Some(&i) = self.by_path.get(&path) else {
            return Evaluated::Absent;
        };
        let entry = &self.entries[i];
        // A literal string or integer is its own value; anything else
        // goes through the evaluator.
        if entry.kind == Some(NodeKind::Name) {
            match &entry.value {
                Some(NameValue::String(s)) => return Evaluated::Value(Value::String(s.clone())),
                Some(NameValue::Integer(n)) => return Evaluated::Value(Value::Integer(*n)),
                _ => {}
            }
        }
        if let Ok(v) = crate::eval::strict::evaluate_object(&path, &[]) {
            return Evaluated::Value(v);
        }
        // The strict evaluator refuses what it does not model (Serialized
        // methods, say). Drivers read these objects through the compatible
        // evaluator, so its answer is the one they act on; the reference
        // packages need the strict evaluator's object references.
        if REFERENCE_PACKAGES.contains(&name) {
            return Evaluated::Failed;
        }
        match crate::eval::evaluate_object(&path, &[]) {
            Ok(v) => Evaluated::Value(v),
            Err(_) => Evaluated::Failed,
        }
    }

    /// `acpi_evaluate_integer(handle, name)`.
    fn integer(&self, handle: &str, name: &str) -> Evaluated<u64> {
        match self.eval(handle, name) {
            Evaluated::Absent => Evaluated::Absent,
            Evaluated::Value(Value::Integer(n)) => Evaluated::Value(n),
            _ => Evaluated::Failed,
        }
    }
}

/// `acpi_scan`'s state while it enumerates.
struct Scanner<'a> {
    ns: &'a Ns,
    out: Vec<AcpiDevice>,
    /// `acpi_fetch_acpi_dev`: handle → device index.
    by_handle: BTreeMap<String, usize>,
    /// `acpi_bus_id_list`: the next instance of each first ID.
    instances: BTreeMap<String, u32>,
    /// `acpi_dep_list` consumers, one per counted supplier, in order.
    deps: Vec<String>,
}

impl<'a> Scanner<'a> {
    fn new(ns: &'a Ns) -> Self {
        Self {
            ns,
            out: Vec::new(),
            by_handle: BTreeMap::new(),
            instances: BTreeMap::new(),
            deps: Vec::new(),
        }
    }

    /// `acpi_find_parent_acpi_dev`: the nearest ancestor that is a device
    /// now; none for the root.
    fn parent_dev(&self, handle: &str) -> Option<usize> {
        if handle == ROOT {
            return None;
        }
        let mut cur = handle;
        loop {
            cur = parent_of(cur);
            if let Some(&i) = self.by_handle.get(cur) {
                return Some(i);
            }
            if cur == ROOT {
                return None;
            }
        }
    }

    /// `acpi_device_add` → `acpi_device_set_name`.
    fn add(&mut self, mut dev: AcpiDevice) -> usize {
        let stem = String::from(dev.hid());
        let next = self.instances.entry(stem.clone()).or_insert(0);
        dev.name = format!("{stem}:{:02x}", *next);
        *next += 1;
        let i = self.out.len();
        if let Some(handle) = &dev.handle {
            self.by_handle.insert(handle.clone(), i);
        }
        self.out.push(dev);
        i
    }

    /// `acpi_info_matches_ids(acpi_get_object_info(path), ids)`: the
    /// object's `_HID`, then each `_CID` when it has a `_HID` (devices and
    /// processors only).
    fn info_matches_ids(&self, path: &str, ids: &[&str]) -> bool {
        if !matches!(
            self.ns.kind(path),
            Some(NodeKind::Device | NodeKind::Processor)
        ) {
            return false;
        }
        let Some(hid) = self.ns.eval(path, "_HID").value().and_then(pnp_id) else {
            return false;
        };
        if ids.contains(&hid.as_str()) {
            return true;
        }
        let cids = self.ns.eval(path, "_CID");
        cids.value()
            .and_then(cid_list)
            .is_some_and(|cids| cids.iter().any(|cid| ids.contains(&cid.as_str())))
    }

    /// `acpi_scan_check_dep`: the `_DEP` suppliers that postpone `handle`
    /// (each one an `acpi_dep_list` entry).
    fn check_dep(&mut self, handle: &str) -> usize {
        if !self.ns.has(handle, "_DEP") || !self.ns.has(handle, "_HID") {
            return 0;
        }
        // acpi_evaluate_reference: a non-empty package of references.
        let Evaluated::Value(Value::Package(items)) = self.ns.eval(handle, "_DEP") else {
            return 0;
        };
        let mut suppliers = Vec::new();
        for item in &items {
            match item {
                Value::String(path) if self.ns.exists(path) => suppliers.push(path.clone()),
                _ => return 0,
            }
        }
        let mut count = 0;
        for supplier in suppliers {
            if self.info_matches_ids(&supplier, &IGNORE_DEP_IDS) {
                continue;
            }
            count += 1;
            self.deps.push(String::from(handle));
        }
        count
    }

    /// `acpi_is_video_device` (nonzero capabilities).
    fn is_video(&self, handle: &str) -> bool {
        let has = |m: &str| self.ns.has(handle, m);
        has("_DOD") || has("_DOS") || has("_ROM") || (has("_VPO") && has("_GPD") && has("_SPD"))
    }

    /// `acpi_ata_match`.
    fn ata_match(&self, handle: &str) -> bool {
        ["_GTF", "_GTM", "_STM", "_SDD"]
            .iter()
            .any(|m| self.ns.has(handle, m))
    }

    /// `acpi_set_pnp_ids` with `acpi_get_object_info`.
    fn set_pnp_ids(&self, dev: &mut AcpiDevice, handle: &str) {
        match dev.bus_type {
            BusType::Device => {}
            BusType::Power => return dev.ids.push(String::from(ACPI_POWER_HID)),
            BusType::Processor => return dev.ids.push(String::from(ACPI_PROCESSOR_OBJECT_HID)),
            BusType::Thermal => {
                dev.platform_id = true;
                return dev.ids.push(String::from(ACPI_THERMAL_HID));
            }
            BusType::PowerButton => return dev.ids.push(String::from(ACPI_BUTTON_HID_POWERF)),
            BusType::SleepButton => return dev.ids.push(String::from(ACPI_BUTTON_HID_SLEEPF)),
        }
        if handle == ROOT {
            return dev.ids.push(String::from(ACPI_SYSTEM_HID));
        }
        if let Some(hid) = self.ns.eval(handle, "_HID").value().and_then(pnp_id) {
            dev.ids.push(hid);
            dev.platform_id = true;
        }
        if let Evaluated::Value(cids) = &dev.cid {
            dev.ids.extend(cids.iter().cloned());
        }
        if let Evaluated::Value(Value::Integer(adr)) = self.ns.eval(handle, "_ADR") {
            dev.adr = Some(adr);
        }
        dev.uid = self.ns.eval(handle, "_UID").value().and_then(unique_id);
        if let Some(cls) = self.ns.eval(handle, "_CLS").value().and_then(class_code) {
            dev.ids.push(cls);
        }
        if self.is_video(handle) {
            dev.ids.push(String::from(ACPI_VIDEO_HID));
            dev.backlight = true;
            return;
        }
        if self.ns.has(handle, "_EJ0")
            && (self.ata_match(handle) || self.ata_match(parent_of(handle)))
        {
            dev.ids.push(String::from(ACPI_BAY_HID));
        } else if self.ns.has(handle, "_DCK") {
            dev.ids.push(String::from(ACPI_DOCK_HID));
        } else if dev.ids.is_empty() && PREDEFINED_DEVICES.contains(&handle) {
            dev.ids.push(String::from(ACPI_BUS_HID));
        }
    }

    /// `_CID` as `acpi_get_object_info` reports it, which evaluates it for
    /// devices and processors only (`cid_show`, and the `_CID` IDs of
    /// `acpi_set_pnp_ids`).
    fn cid(&self, bus_type: BusType, handle: &str) -> Evaluated<Vec<String>> {
        match self.ns.eval(handle, "_CID") {
            Evaluated::Absent => Evaluated::Absent,
            Evaluated::Value(v) if matches!(bus_type, BusType::Device | BusType::Processor) => {
                cid_list(&v).map_or(Evaluated::Failed, Evaluated::Value)
            }
            _ => Evaluated::Failed,
        }
    }

    /// The objects behind the optional sysfs files.
    fn optional_objects(&self, dev: &mut AcpiDevice, handle: &str) {
        dev.sta = self.ns.integer(handle, "_STA");
        dev.description = match self.ns.eval(handle, "_STR") {
            Evaluated::Absent => Evaluated::Absent,
            // acpi_evaluate_object_typed(…, ACPI_TYPE_BUFFER); a String
            // is converted to a Buffer of its bytes (`_STR` must return
            // a Buffer: acpi_ns_convert_to_buffer).
            Evaluated::Value(Value::Buffer(b)) => Evaluated::Value(utf16le_description(&b)),
            Evaluated::Value(Value::String(s)) => {
                Evaluated::Value(utf16le_description(s.as_bytes()))
            }
            _ => Evaluated::Failed,
        };
        dev.sun = self.ns.integer(handle, "_SUN");
        dev.hrv = self.ns.integer(handle, "_HRV");
        dev.ejectable = self.ns.has(handle, "_EJ0");
    }

    /// `acpi_extract_power_resources(package, start)`: the referenced power
    /// resources, each added as a device; `None` (the list dropped, the
    /// devices kept) at the first element that is not one.
    fn extract_power_resources(&mut self, items: &[Value], start: usize) -> Option<Vec<usize>> {
        let mut list = Vec::new();
        for (i, item) in items.iter().enumerate().skip(start) {
            let Value::String(path) = item else {
                return None;
            };
            if items[start..i].contains(item) {
                continue;
            }
            list.push(self.add_power_resource(path)?);
        }
        Some(list)
    }

    /// `acpi_add_power_resource`: the device of `handle`, added as a power
    /// resource unless it already exists.
    fn add_power_resource(&mut self, handle: &str) -> Option<usize> {
        if let Some(&i) = self.by_handle.get(handle) {
            return Some(i);
        }
        if self.ns.kind(handle) != Some(NodeKind::PowerResource) {
            return None;
        }
        let mut dev = AcpiDevice::new(BusType::Power, Some(handle), self.parent_dev(handle));
        dev.cid = self.cid(BusType::Power, handle);
        self.set_pnp_ids(&mut dev, handle);
        self.optional_objects(&mut dev, handle);
        Some(self.add(dev))
    }

    /// `acpi_bus_get_power_flags`.
    fn get_power_flags(&mut self, dev: &mut AcpiDevice, handle: &str) {
        if !self.ns.has(handle, "_PS0") && !self.ns.has(handle, "_PR0") {
            return;
        }
        dev.power_manageable = true;
        let mut lists: [Vec<usize>; 4] = Default::default();
        for (state, list) in lists.iter_mut().enumerate() {
            if let Evaluated::Value(Value::Package(items)) =
                self.ns.eval(handle, &format!("_PR{state}"))
            {
                if !items.is_empty() {
                    *list = self.extract_power_resources(&items, 0).unwrap_or_default();
                }
            }
        }
        if !lists[0].is_empty() {
            dev.has_power_resources = true;
            dev.power_resources = lists;
        }
    }

    /// `acpi_bus_get_wakeup_device_flags`: the `_PRW` power resources
    /// are added as devices once the GPE and sleep-state elements check
    /// out (`acpi_bus_extract_wakeup_device_power_package`); they are kept
    /// when `acpi_setup_gpe_for_wake` would succeed (`acpi_wakeup_gpe_init`).
    fn get_wakeup_flags(&mut self, dev: &mut AcpiDevice, handle: &str) {
        let Evaluated::Value(Value::Package(items)) = self.ns.eval(handle, "_PRW") else {
            return;
        };
        if items.len() < 2 {
            return;
        }
        // A GPE of a GPE block device never resolves: only
        // `acpi_install_gpe_block` attaches a block, and Linux never calls
        // it. One of the FADT blocks does when the block has it.
        let fadt_gpe = match &items[0] {
            Value::Package(block) => match block.as_slice() {
                [Value::String(device), Value::Integer(_), ..] if self.ns.exists(device) => None,
                _ => return,
            },
            Value::Integer(gpe) => Some(*gpe as u32),
            _ => return,
        };
        if !matches!(items[1], Value::Integer(_)) {
            return;
        }
        let Some(resources) = self.extract_power_resources(&items, 2) else {
            return;
        };
        // acpi_setup_gpe_for_wake: the wake device must be a Device.
        let is_device = handle == ROOT || self.ns.kind(handle) == Some(NodeKind::Device);
        if is_device && fadt_gpe.is_some_and(narf_acpi::gpe_wake::supported) {
            dev.wakeup_resources = Some(resources);
        }
    }

    /// `acpi_add_single_object` for a namespace object.
    fn add_single_object(&mut self, handle: &str, bus_type: BusType) -> usize {
        let mut dev = AcpiDevice::new(bus_type, Some(handle), self.parent_dev(handle));
        dev.cid = self.cid(bus_type, handle);
        self.set_pnp_ids(&mut dev, handle);
        self.optional_objects(&mut dev, handle);
        // acpi_scan_init_status: devices and processors only.
        if matches!(bus_type, BusType::Device | BusType::Processor) {
            dev.status = match dev.sta {
                Evaluated::Absent => ACPI_STA_DEFAULT,
                Evaluated::Failed => 0,
                Evaluated::Value(sta) => sta,
            };
        }
        self.get_power_flags(&mut dev, handle);
        self.get_wakeup_flags(&mut dev, handle);
        if dev.ids.iter().any(|id| id == PCI_ROOT_ID) {
            dev.pci_root = match (
                self.ns.integer(handle, "_SEG"),
                self.ns.integer(handle, "_BBN"),
            ) {
                (Evaluated::Failed, _) | (_, Evaluated::Failed) => None,
                (seg, bbn) => Some((
                    seg.value().copied().unwrap_or(0) as u16,
                    bbn.value().copied().unwrap_or(0) as u8,
                )),
            };
            dev.pxm = self.get_pxm(handle);
        }
        self.add(dev)
    }

    /// `acpi_get_pxm(handle)`: the `_PXM` of `handle` or of its nearest
    /// ancestor that has one, up to the root.
    fn get_pxm(&self, handle: &str) -> Option<u32> {
        let mut path = handle;
        loop {
            if let Evaluated::Value(pxm) = self.ns.integer(path, "_PXM") {
                return u32::try_from(pxm).ok();
            }
            if path == ROOT {
                return None;
            }
            path = parent_of(path);
        }
    }

    /// `acpi_bus_check_add`: whether the walk descends below `entry`.
    fn check_add(&mut self, entry: usize, first_pass: bool) -> bool {
        let ns = self.ns;
        let path = ns.entries[entry].path.as_str();
        if self.by_handle.contains_key(path) {
            return true;
        }
        let bus_type = if path == ROOT {
            BusType::Device
        } else {
            match ns.kind(path) {
                Some(NodeKind::Device) => {
                    if first_pass && self.check_dep(path) > 0 {
                        return false;
                    }
                    BusType::Device
                }
                Some(NodeKind::Processor) => BusType::Processor,
                Some(NodeKind::ThermalZone) => BusType::Thermal,
                Some(NodeKind::PowerResource) => {
                    let _ = self.add_power_resource(path);
                    return true;
                }
                _ => return true,
            }
        };
        self.add_single_object(path, bus_type);
        true
    }

    /// `acpi_walk_namespace(ACPI_TYPE_ANY, start, …)`: every descendant of
    /// `start`, pre-order, skipping the subtree of an object whose
    /// [`Self::check_add`] says not to descend.
    fn walk(&mut self, start: usize, first_pass: bool) {
        let ns = self.ns;
        let mut stack: Vec<(usize, usize)> = alloc::vec![(start, 0)];
        while let Some(top) = stack.last_mut() {
            let (node, next) = *top;
            let Some(&child) = ns.entries[node].children.get(next) else {
                stack.pop();
                continue;
            };
            top.1 += 1;
            if self.check_add(child, first_pass) {
                stack.push((child, 0));
            }
        }
    }

    /// `acpi_bus_scan_fixed`'s `acpi_add_single_object(&adev, NULL, type)`.
    fn add_fixed(&mut self, bus_type: BusType) {
        let mut dev = AcpiDevice::new(bus_type, None, Some(0));
        self.set_pnp_ids(&mut dev, "");
        self.add(dev);
    }
}

/// Enumerate the current namespace (`acpi_bus_scan(ACPI_ROOT_OBJECT)` then
/// `acpi_bus_scan_fixed` under `fadt_flags`, none without an FADT). Runs
/// AML; never call it holding a spinlock. Empty when no table was loaded.
pub fn scan_namespace(fadt_flags: Option<u32>) -> Vec<AcpiDevice> {
    let mut nodes = Vec::new();
    crate::copy_nodes(&mut nodes);
    if nodes.is_empty() {
        return Vec::new();
    }
    let ns = Ns::new(&nodes);
    drop(nodes);
    let mut scan = Scanner::new(&ns);
    // Pass 1: devices with unmet dependencies are skipped.
    scan.check_add(0, true);
    scan.walk(0, true);
    // Pass 2 (acpi_scan_postponed): each postponed consumer's branch.
    let deps = core::mem::take(&mut scan.deps);
    for consumer in deps {
        if scan.by_handle.contains_key(&consumer) {
            continue;
        }
        let Some(&entry) = ns.by_path.get(&consumer) else {
            continue;
        };
        if scan.check_add(entry, false) {
            scan.walk(entry, false);
        }
    }
    if let Some(flags) = fadt_flags {
        if flags & ACPI_FADT_HW_REDUCED == 0 {
            if flags & ACPI_FADT_POWER_BUTTON == 0 {
                scan.add_fixed(BusType::PowerButton);
            }
            if flags & ACPI_FADT_SLEEP_BUTTON == 0 {
                scan.add_fixed(BusType::SleepButton);
            }
        }
    }
    scan.out
}

/// Arena-backed stored form of [`AcpiDevice`]: the recorded
/// scan is built by AML evaluation and read by bus/sysfs code
/// across domains, so its names/ids/resource lists must not
/// key to the scanning domain. `AcpiDevice` stays the snapshot
/// shape callers hold.
#[derive(Debug)]
pub(crate) struct StoredDevice {
    name: narf_lib::tcb_arena::TcbString,
    parent: Option<usize>,
    handle: Option<narf_lib::tcb_arena::TcbString>,
    bus_type: BusType,
    ids: narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbString>,
    platform_id: bool,
    backlight: bool,
    adr: Option<u64>,
    uid: Option<narf_lib::tcb_arena::TcbString>,
    cid: Evaluated<narf_lib::tcb_arena::TcbVec<narf_lib::tcb_arena::TcbString>>,
    status: u64,
    sta: Evaluated<u64>,
    description: Evaluated<narf_lib::tcb_arena::TcbString>,
    sun: Evaluated<u64>,
    hrv: Evaluated<u64>,
    ejectable: bool,
    power_manageable: bool,
    has_power_resources: bool,
    power_resources: [narf_lib::tcb_arena::TcbVec<usize>; 4],
    wakeup_resources: Option<narf_lib::tcb_arena::TcbVec<usize>>,
    pci_root: Option<(u16, u8)>,
    pxm: Option<u32>,
}

fn stored_string(s: &str) -> narf_lib::tcb_arena::TcbString {
    narf_lib::tcb_arena::TcbString::copy_from_str(s)
}

impl StoredDevice {
    fn from_snapshot(dev: &AcpiDevice) -> Self {
        Self {
            name: stored_string(&dev.name),
            parent: dev.parent,
            handle: dev.handle.as_deref().map(stored_string),
            bus_type: dev.bus_type,
            ids: dev.ids.iter().map(|s| stored_string(s)).collect(),
            platform_id: dev.platform_id,
            backlight: dev.backlight,
            adr: dev.adr,
            uid: dev.uid.as_deref().map(stored_string),
            cid: match &dev.cid {
                Evaluated::Absent => Evaluated::Absent,
                Evaluated::Failed => Evaluated::Failed,
                Evaluated::Value(ids) => {
                    Evaluated::Value(ids.iter().map(|s| stored_string(s)).collect())
                }
            },
            status: dev.status,
            sta: dev.sta.clone(),
            description: match &dev.description {
                Evaluated::Absent => Evaluated::Absent,
                Evaluated::Failed => Evaluated::Failed,
                Evaluated::Value(s) => Evaluated::Value(stored_string(s)),
            },
            sun: dev.sun.clone(),
            hrv: dev.hrv.clone(),
            ejectable: dev.ejectable,
            power_manageable: dev.power_manageable,
            has_power_resources: dev.has_power_resources,
            power_resources: dev
                .power_resources
                .iter()
                .map(|list| list.iter().copied().collect())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap_or_default(),
            wakeup_resources: dev
                .wakeup_resources
                .as_ref()
                .map(|list| list.iter().copied().collect()),
            pci_root: dev.pci_root,
            pxm: dev.pxm,
        }
    }

    fn snapshot(&self) -> AcpiDevice {
        AcpiDevice {
            name: String::from(self.name.as_str()),
            parent: self.parent,
            handle: self.handle.as_ref().map(|s| String::from(s.as_str())),
            bus_type: self.bus_type,
            ids: self.ids.iter().map(|s| String::from(s.as_str())).collect(),
            platform_id: self.platform_id,
            backlight: self.backlight,
            adr: self.adr,
            uid: self.uid.as_ref().map(|s| String::from(s.as_str())),
            cid: match &self.cid {
                Evaluated::Absent => Evaluated::Absent,
                Evaluated::Failed => Evaluated::Failed,
                Evaluated::Value(ids) => {
                    Evaluated::Value(ids.iter().map(|s| String::from(s.as_str())).collect())
                }
            },
            status: self.status,
            sta: self.sta.clone(),
            description: match &self.description {
                Evaluated::Absent => Evaluated::Absent,
                Evaluated::Failed => Evaluated::Failed,
                Evaluated::Value(s) => Evaluated::Value(String::from(s.as_str())),
            },
            sun: self.sun.clone(),
            hrv: self.hrv.clone(),
            ejectable: self.ejectable,
            power_manageable: self.power_manageable,
            has_power_resources: self.has_power_resources,
            power_resources: self
                .power_resources
                .iter()
                .map(|list| list.as_slice().to_vec())
                .collect::<Vec<_>>()
                .try_into()
                .unwrap_or_default(),
            wakeup_resources: self
                .wakeup_resources
                .as_ref()
                .map(|list| list.as_slice().to_vec()),
            pci_root: self.pci_root,
            pxm: self.pxm,
        }
    }
}

/// The recorded scan; `None` before the first one.
pub(crate) type Scanned =
    Option<narf_lib::tcb_arena::TcbArc<narf_lib::tcb_arena::TcbVec<StoredDevice>>>;

static SCANNED: SharedRegistryLock<Scanned> = SharedRegistryLock::new(None);

/// Test-only: replace the recorded scan, returning the old one.
#[cfg(feature = "kernel-test")]
pub(crate) fn __swap_scanned_for_test(scan: Scanned) -> Scanned {
    core::mem::replace(&mut *SCANNED.lock(), scan)
}

/// The machine's ACPI devices, enumerated on the first call (`acpi_scan_init`)
/// and kept: later calls return the same list. Runs AML on the first call;
/// never call it holding a spinlock.
pub fn acpi_bus_scan() -> Arc<Vec<AcpiDevice>> {
    if let Some(devices) = scanned() {
        return devices;
    }
    let flags = narf_acpi::fadt_pm().map(|fadt| fadt.flags);
    let devices: narf_lib::tcb_arena::TcbVec<StoredDevice> = scan_namespace(flags)
        .iter()
        .map(StoredDevice::from_snapshot)
        .collect();
    let stored = SCANNED
        .lock()
        .get_or_insert_with(|| narf_lib::tcb_arena::TcbArc::new(devices))
        .clone();
    Arc::new(stored.iter().map(StoredDevice::snapshot).collect())
}

/// The enumerated devices, `None` before [`acpi_bus_scan`] ran. Never
/// runs AML. A fresh snapshot each call; the recorded scan
/// itself is arena-backed.
pub fn scanned() -> Option<Arc<Vec<AcpiDevice>>> {
    SCANNED
        .lock()
        .as_ref()
        .map(|stored| Arc::new(stored.iter().map(StoredDevice::snapshot).collect()))
}

/// The device of namespace object `handle` (`acpi_fetch_acpi_dev`) in
/// `devices`.
pub fn find(devices: &[AcpiDevice], handle: &str) -> Option<usize> {
    devices
        .iter()
        .position(|d| d.handle.as_deref() == Some(handle))
}

/// `dev_name(&adev->dev)` of namespace object `handle`, once scanned.
pub fn device_name(handle: &str) -> Option<String> {
    let devices = scanned()?;
    find(&devices, handle).map(|i| devices[i].name.clone())
}

const FIND_CHILD_MIN_SCORE: i32 = 1;
const FIND_CHILD_MID_SCORE: i32 = 2;
const FIND_CHILD_MAX_SCORE: i32 = 3;
const ENODEV: i32 = -19;

/// `find_child_checks`.
fn find_child_checks(devices: &[AcpiDevice], i: usize, check_children: bool) -> i32 {
    let dev = &devices[i];
    if check_children && !devices.iter().any(|c| c.parent == Some(i)) {
        return ENODEV;
    }
    if !dev.sta.exists() {
        return if dev.backlight {
            FIND_CHILD_MID_SCORE
        } else {
            FIND_CHILD_MIN_SCORE
        };
    }
    if !dev.present() {
        return ENODEV;
    }
    if dev.platform_id {
        return FIND_CHILD_MIN_SCORE;
    }
    FIND_CHILD_MAX_SCORE
}

/// `acpi_find_child_device(parent, address, check_children)`: the child of
/// `parent` whose `_ADR` is `address`; among several, the best scored by
/// `find_child_checks`, the earlier one on a tie.
pub fn find_child_device(
    devices: &[AcpiDevice],
    parent: usize,
    address: u64,
    check_children: bool,
) -> Option<usize> {
    let mut found: Option<usize> = None;
    let mut score = 0;
    for (i, dev) in devices.iter().enumerate() {
        if dev.parent != Some(parent) || dev.adr != Some(address) {
            continue;
        }
        let Some(first) = found else {
            found = Some(i);
            continue;
        };
        if score == 0 {
            let s = find_child_checks(devices, first, check_children);
            if s == FIND_CHILD_MAX_SCORE {
                return found;
            }
            score = s;
        }
        let s = find_child_checks(devices, i, check_children);
        if s > score {
            found = Some(i);
            if s == FIND_CHILD_MAX_SCORE {
                return found;
            }
            score = s;
        }
    }
    found
}

/// The present PCI root (`PNP0A03`) whose `_SEG` / `_BBN` is
/// `(segment, bus)`: the ACPI companion of host bridge
/// `pci<segment>:<bus>`.
pub fn pci_root(devices: &[AcpiDevice], segment: u16, bus: u8) -> Option<usize> {
    devices
        .iter()
        .position(|d| d.pci_root == Some((segment, bus)) && d.present())
}

#[cfg(feature = "kernel-test")]
#[path = "acpi_scan_tests.rs"]
mod tests;
