// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/firmware-attributes/dell-wmi-sysman/`: Dell BIOS
//! settings and passwords, as `drivers/platform/x86/dell/dell-wmi-sysman/`
//! publishes them.
//!
//! The BIOS describes each setting as a package in one of four data
//! blocks (enumeration, integer, string, password object):
//! `{name, language code, display name, default, current, modifier, …}`.
//! Each becomes `attributes/<name>/` (or `authentication/<name>/` for a
//! password object) with the per-type files of
//! `enum-attributes.c` / `int-attributes.c` / `string-attributes.c` /
//! `passobj-attributes.c`. `attributes/{reset_bios,pending_reboot}` come
//! from `sysman.c`.
//!
//! Writes go through the BIOS-attributes interface (`SetAttribute`,
//! method 4; `SetBiosDefaults`, method 3) and the password interface
//! (method 1) as `biosattr-interface.c` / `passwordattr-interface.c`
//! build them: a security area carrying the admin password, then each
//! string as a `u16` byte length and UTF-16 text. The integer status
//! maps through `map_wmi_error`.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_aml::Value;
use narf_filesystem::sysfs::firmware_attributes::{self as class, eio};
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::FsError;
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use zeroize::Zeroizing;

use super::{
    attr_ro, attr_rw, attr_wo, c_str, kstrtoint, line, package, require_admin, sysfs_match_string,
    utf8, OpGate, Secret, WmiBus,
};

/// `DRIVER_NAME`, the class device name.
pub const DEVICE_NAME: &str = "dell-wmi-sysman";

pub const DELL_WMI_BIOS_ENUMERATION_ATTRIBUTE_GUID: &str = "F1DDEE52-063C-4784-A11E-8A06684B9BF5";
pub const DELL_WMI_BIOS_INTEGER_ATTRIBUTE_GUID: &str = "F1DDEE52-063C-4784-A11E-8A06684B9BFA";
pub const DELL_WMI_BIOS_STRING_ATTRIBUTE_GUID: &str = "F1DDEE52-063C-4784-A11E-8A06684B9BF9";
pub const DELL_WMI_BIOS_PASSOBJ_ATTRIBUTE_GUID: &str = "0894B8D6-44A6-4719-97D7-6AD24108BFD4";
pub const DELL_WMI_BIOS_ATTRIBUTES_INTERFACE_GUID: &str = "F1DDEE52-063C-4784-A11E-8A06684B9BF4";
pub const DELL_WMI_BIOS_PASSWORD_INTERFACE_GUID: &str = "70FE8229-D03B-4214-A1C6-1F884B1A892A";

const MAX_BUFF: usize = 512;

/// `biosattr-interface.c` method ids.
pub const SETBIOSDEFAULTS_METHOD_ID: u32 = 0x03;
pub const SETATTRIBUTE_METHOD_ID: u32 = 0x04;
/// `passwordattr-interface.c::call_password_interface`.
pub const SETPASSWORD_METHOD_ID: u32 = 0x01;

/// `reset_types[]`.
const RESET_TYPES: [&str; 4] = ["builtinsafe", "lastknowngood", "factory", "custom"];

const ENUM_MIN_ELEMENTS: usize = 8;
const INT_MIN_ELEMENTS: usize = 9;
const STR_MIN_ELEMENTS: usize = 8;
const PO_MIN_ELEMENTS: usize = 4;

const ATTR_NAME: usize = 0;
const DISPL_NAME_LANG_CODE: usize = 1;
const DISPLAY_NAME: usize = 2;
const DEFAULT_VAL: usize = 3;
const CURRENT_VAL: usize = 4;
const MODIFIER: usize = 5;
const MIN_VALUE: usize = 6;
const MAX_VALUE: usize = 7;
const SCALAR_INCR: usize = 8;
const MIN_LEN: usize = 6;
const MAX_LEN: usize = 7;
const IS_PASS_SET: usize = 1;
const MIN_PASS_LEN: usize = 2;
const MAX_PASS_LEN: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Enumeration,
    Integer,
    Str,
    PasswordObject,
}

impl Kind {
    fn guid(self) -> &'static str {
        match self {
            Kind::Enumeration => DELL_WMI_BIOS_ENUMERATION_ATTRIBUTE_GUID,
            Kind::Integer => DELL_WMI_BIOS_INTEGER_ATTRIBUTE_GUID,
            Kind::Str => DELL_WMI_BIOS_STRING_ATTRIBUTE_GUID,
            Kind::PasswordObject => DELL_WMI_BIOS_PASSOBJ_ATTRIBUTE_GUID,
        }
    }

    fn min_elements(self) -> usize {
        match self {
            Kind::Enumeration => ENUM_MIN_ELEMENTS,
            Kind::Integer => INT_MIN_ELEMENTS,
            Kind::Str => STR_MIN_ELEMENTS,
            Kind::PasswordObject => PO_MIN_ELEMENTS,
        }
    }
}

/// One setting's description (`enumeration_data` / `integer_data` /
/// `str_data` / `po_data`).
#[derive(Clone, Debug, Default)]
struct AttrData {
    instance: u8,
    attribute_name: String,
    display_name_language_code: String,
    display_name: String,
    /// String default (enumeration, string).
    default_value: String,
    dell_modifier: String,
    /// `;`-terminated entries (enumeration).
    dell_value_modifier: String,
    possible_values: String,
    /// Integer default / bounds / step, string lengths, password lengths.
    int_default: i32,
    min: i32,
    max: i32,
    scalar_increment: i32,
}

#[derive(Debug)]
struct State {
    current_admin_password: Secret,
    current_system_password: Secret,
    pending_changes: bool,
    reset_option: Option<usize>,
}

/// One bound sysman interface (`struct wmi_sysman_priv`).
pub struct DellSysman {
    bus: Arc<dyn WmiBus>,
    gate: OpGate,
    state: IrqSafeSpinLock<State>,
    attrs: Vec<(Kind, AttrData)>,
    device: IrqSafeSpinLock<TcbWeak<Kobject>>,
}

impl core::fmt::Debug for DellSysman {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DellSysman")
            .field("attrs", &self.attrs.len())
            .finish_non_exhaustive()
    }
}

static BOUND: SharedRegistryLock<Option<Arc<DellSysman>>> = SharedRegistryLock::new(None);

// ── Wire format ───────────────────────────────────────────────────────

/// `map_wmi_error`.
pub fn map_wmi_error(code: i32) -> Result<(), FsError> {
    match code {
        0 => Ok(()),
        1 => Err(eio()),
        2 => Err(FsError::InvalidData),
        3 => Err(FsError::PermissionDenied),
        4 => Err(FsError::OperationNotSupported),
        5 => Err(FsError::OutOfMemory),
        6 => Err(FsError::Protocol),
        _ => Err(eio()),
    }
}

/// `calculate_security_buffer`: type and length words, then the
/// password padded to an even length.
fn security_size(auth: &str) -> usize {
    8 + auth.len().next_multiple_of(2)
}

/// `populate_security_buffer`: plain text (type 1) when a password is
/// set, else type 0, length 0.
fn put_security(out: &mut [u8], auth: &str) {
    let len = auth.len();
    out[0..4].copy_from_slice(&((len != 0) as u32).to_le_bytes());
    out[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    out[8..8 + len].copy_from_slice(auth.as_bytes());
}

/// `calculate_string_buffer`: a `u16` length and one UTF-16 unit per
/// input byte (an upper bound).
fn string_size(s: &str) -> usize {
    2 + s.len() * 2
}

/// `populate_string_buffer`: byte length, then host-endian UTF-16.
/// Returns the bytes used; `-ERANGE` past `U16_MAX`.
fn put_string(out: &mut [u8], s: &str) -> Result<usize, FsError> {
    let mut at = 2;
    for unit in s.encode_utf16() {
        out[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        at += 2;
    }
    let len = at - 2;
    if len > u16::MAX as usize {
        return Err(FsError::OutOfRange);
    }
    out[0..2].copy_from_slice(&(len as u16).to_le_bytes());
    Ok(at)
}

/// The argument of a BIOS / password interface call: the security area,
/// then each string; sized as Linux sizes it, so a non-ASCII string
/// leaves zero padding at the end.
fn build_args(
    admin_password: &str,
    strings: &[&str],
    tail: &[u8],
) -> Result<Zeroizing<Vec<u8>>, FsError> {
    let sec = security_size(admin_password);
    let size = sec + strings.iter().map(|s| string_size(s)).sum::<usize>() + tail.len();
    let mut buf = Zeroizing::new(alloc::vec![0u8; size]);
    put_security(&mut buf[..sec], admin_password);
    let mut at = sec;
    for s in strings {
        let end = at + string_size(s);
        at += put_string(&mut buf[at..end], s)?;
    }
    buf[at..at + tail.len()].copy_from_slice(tail);
    Ok(buf)
}

/// `strlcpy_attr`: strings of `MAX_BUFF` bytes or more are dropped.
fn strlcpy_attr(src: &str) -> String {
    if src.len() < MAX_BUFF {
        String::from(src)
    } else {
        String::new()
    }
}

/// `append_enum_string`: `src` and a `;`, within `MAX_BUFF`.
fn append_enum_string(dest: &mut String, src: &str) -> Result<(), FsError> {
    if dest.len() + src.len() >= MAX_BUFF {
        return Err(FsError::InvalidData);
    }
    dest.push_str(src);
    if dest.len() + 1 >= MAX_BUFF {
        return Err(FsError::InvalidData);
    }
    dest.push(';');
    Ok(())
}

fn elem_str(e: &[Value], i: usize) -> Result<&str, FsError> {
    match e.get(i) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(FsError::InvalidData),
    }
}

/// An integer element as the C code reads it into an `int`.
fn elem_int(e: &[Value], i: usize) -> Result<i32, FsError> {
    match e.get(i) {
        Some(Value::Integer(v)) => Ok(*v as i32),
        _ => Err(FsError::InvalidData),
    }
}

/// `populate_enum_data` / `populate_int_data` / `populate_str_data` /
/// `populate_po_data`: a wrong element type fails the whole probe.
fn populate(kind: Kind, instance: u8, e: &[Value]) -> Result<AttrData, FsError> {
    let mut d = AttrData {
        instance,
        attribute_name: strlcpy_attr(elem_str(e, ATTR_NAME)?),
        ..AttrData::default()
    };
    if kind == Kind::PasswordObject {
        d.min = elem_int(e, MIN_PASS_LEN)?;
        d.max = elem_int(e, MAX_PASS_LEN)?;
        return Ok(d);
    }
    d.display_name_language_code = strlcpy_attr(elem_str(e, DISPL_NAME_LANG_CODE)?);
    d.display_name = strlcpy_attr(elem_str(e, DISPLAY_NAME)?);
    match kind {
        Kind::Integer => d.int_default = elem_int(e, DEFAULT_VAL)?,
        _ => d.default_value = strlcpy_attr(elem_str(e, DEFAULT_VAL)?),
    }
    d.dell_modifier = strlcpy_attr(elem_str(e, MODIFIER)?);
    match kind {
        Kind::Enumeration => {
            let mut next = MODIFIER + 1;
            let count = elem_int(e, next)?;
            next += 1;
            for _ in 0..count.max(0) {
                append_enum_string(&mut d.dell_value_modifier, elem_str(e, next)?)?;
                next += 1;
            }
            let count = elem_int(e, next)?;
            next += 1;
            for _ in 0..count.max(0) {
                append_enum_string(&mut d.possible_values, elem_str(e, next)?)?;
                next += 1;
            }
        }
        Kind::Integer => {
            d.min = elem_int(e, MIN_VALUE)?;
            d.max = elem_int(e, MAX_VALUE)?;
            d.scalar_increment = elem_int(e, SCALAR_INCR)?;
        }
        Kind::Str => {
            d.min = elem_int(e, MIN_LEN)?;
            d.max = elem_int(e, MAX_LEN)?;
        }
        Kind::PasswordObject => {}
    }
    Ok(d)
}

// ── Driver ────────────────────────────────────────────────────────────

impl DellSysman {
    fn notify(&self) {
        let dev = self.device.lock().upgrade();
        if let Some(dev) = dev {
            class::notify_change(&dev);
        }
    }

    /// `call_biosattributes_interface`: any completed call marks a
    /// reboot pending (and signals it the first time), whatever status
    /// the BIOS returns.
    fn call_bios_attributes(&self, input: &[u8], method_id: u32) -> Result<(), FsError> {
        let out = self
            .bus
            .evaluate_method(DELL_WMI_BIOS_ATTRIBUTES_INTERFACE_GUID, 0, method_id, input)
            .map_err(|_| eio())?;
        let ret = match out {
            Some(Value::Integer(v)) => v as i32,
            _ => -5, // -EIO
        };
        let first = !core::mem::replace(&mut self.state.lock().pending_changes, true);
        if first {
            self.notify();
        }
        map_wmi_error(ret)
    }

    /// `call_password_interface`: `KOBJ_CHANGE` after every completed
    /// call, so userspace re-reads `is_enabled`.
    fn call_password(&self, input: &[u8]) -> Result<(), FsError> {
        let out = self
            .bus
            .evaluate_method(
                DELL_WMI_BIOS_PASSWORD_INTERFACE_GUID,
                0,
                SETPASSWORD_METHOD_ID,
                input,
            )
            .map_err(|_| eio())?;
        let ret = match out {
            Some(Value::Integer(v)) => v as i32,
            _ => -5,
        };
        self.notify();
        map_wmi_error(ret)
    }

    /// Wipe the stored passwords on unbind, rather than whenever the last
    /// sysfs reference goes (Linux leaves them in `wmi_priv`).
    fn wipe_secrets(&self) {
        let mut st = self.state.lock();
        st.current_admin_password = Secret::new(String::new());
        st.current_system_password = Secret::new(String::new());
    }

    fn admin_password(&self) -> Secret {
        self.state.lock().current_admin_password.clone()
    }

    /// `set_attribute`.
    fn set_attribute(&self, name: &str, value: &str) -> Result<(), FsError> {
        let _op = self.gate.lock();
        let admin = self.admin_password();
        let buf = build_args(&admin, &[name, value], &[])?;
        self.call_bios_attributes(&buf, SETATTRIBUTE_METHOD_ID)
    }

    /// `set_bios_defaults`.
    fn set_bios_defaults(&self, deftype: u8) -> Result<(), FsError> {
        let _op = self.gate.lock();
        let admin = self.admin_password();
        let buf = build_args(&admin, &[], &[deftype])?;
        self.call_bios_attributes(&buf, SETBIOSDEFAULTS_METHOD_ID)
    }

    /// The instance's package, re-queried (`get_wmiobj_pointer`).
    fn query(&self, kind: Kind, d: &AttrData) -> Result<narf_aml::SharedVec<Value>, FsError> {
        match self.bus.query_block(kind.guid(), d.instance) {
            Some(Value::Package(p)) if p.len() >= kind.min_elements() => Ok(p),
            _ => Err(eio()),
        }
    }

    /// `current_value_show` of each type.
    fn current_value_show(&self, i: usize) -> Result<String, FsError> {
        let (kind, d) = &self.attrs[i];
        let p = self.query(*kind, d)?;
        match (kind, p.get(CURRENT_VAL)) {
            (Kind::Integer, Some(Value::Integer(v))) => Ok(format!("{}\n", *v as i64)),
            (Kind::Enumeration | Kind::Str, Some(Value::String(s))) => Ok(line(s)),
            _ => Err(eio()),
        }
    }

    /// `validate_<type>_input`, then `set_attribute`
    /// (`attribute_property_store`).
    fn current_value_store(&self, i: usize, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let (kind, d) = &self.attrs[i];
        // kstrdup, then the first newline within the write ends it.
        let s = c_str(buf);
        let s = match s.iter().position(|&b| b == b'\n') {
            Some(n) => &s[..n],
            None => s,
        };
        let mut value = utf8(s)?;
        match kind {
            Kind::Enumeration => {
                let ok = d
                    .possible_values
                    .split(';')
                    .filter(|p| !p.is_empty())
                    .any(|p| p.eq_ignore_ascii_case(value));
                if !ok {
                    return Err(FsError::InvalidData);
                }
            }
            Kind::Integer => {
                let v = kstrtoint(value.as_bytes(), 0)?;
                if v < d.min || v > d.max {
                    return Err(FsError::InvalidData);
                }
                // The BIOS reads "+5" as 0.
                value = value.strip_prefix('+').unwrap_or(value);
            }
            Kind::Str => {
                let len = value.len() as i32;
                if len < d.min || len > d.max {
                    return Err(FsError::InvalidData);
                }
            }
            Kind::PasswordObject => return Err(eio()),
        }
        // `set_attribute(kobj->name, …)`: the directory's name.
        self.set_attribute(&kobject_name(&d.attribute_name), value)
    }

    /// `reset_bios_show`: every type, the selected one bracketed, each
    /// followed by a space.
    fn reset_bios_show(&self) -> String {
        let selected = self.state.lock().reset_option;
        let mut out = String::new();
        for (i, t) in RESET_TYPES.iter().enumerate() {
            if Some(i) == selected {
                out.push_str(&format!("[{}] ", t));
            } else {
                out.push_str(&format!("{} ", t));
            }
        }
        out.push('\n');
        out
    }

    /// `reset_bios_store`.
    fn reset_bios_store(&self, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let t = sysfs_match_string(&RESET_TYPES, buf).ok_or(FsError::InvalidData)?;
        self.set_bios_defaults(t as u8)?;
        self.state.lock().reset_option = Some(t);
        Ok(())
    }

    /// `is_enabled_show`: re-queried every read.
    fn is_enabled_show(&self, i: usize) -> Result<String, FsError> {
        let (kind, d) = &self.attrs[i];
        let p = self.query(*kind, d)?;
        match p.get(IS_PASS_SET) {
            Some(Value::Integer(v)) => Ok(format!("{}\n", *v as i64)),
            _ => Err(eio()),
        }
    }

    /// `current_password_store`: one trailing newline is dropped; the
    /// BIOS checks the length bounds.
    fn current_password_store(&self, i: usize, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let s = c_str(buf);
        let s = s.strip_suffix(b"\n").unwrap_or(s);
        if s.len() >= MAX_BUFF {
            return Err(FsError::InvalidData);
        }
        let pwd = Secret::new(String::from(utf8(s)?));
        let mut st = self.state.lock();
        match self.attrs[i].1.attribute_name.as_str() {
            "Admin" => st.current_admin_password = pwd,
            "System" => st.current_system_password = pwd,
            _ => return Err(eio()),
        }
        Ok(())
    }

    /// `new_password_store` / `set_new_password`.
    fn new_password_store(&self, i: usize, buf: &[u8]) -> Result<(), FsError> {
        require_admin()?;
        let s = c_str(buf);
        let s = match s.iter().position(|&b| b == b'\n') {
            Some(n) => &s[..n],
            None => s,
        };
        if s.len() > MAX_BUFF {
            return Err(FsError::InvalidData);
        }
        let new = Secret::new(String::from(utf8(s)?));
        let password_type = self.attrs[i].1.attribute_name.as_str();
        let _op = self.gate.lock();
        let (admin, current) = {
            let st = self.state.lock();
            let current = match password_type {
                "Admin" => st.current_admin_password.clone(),
                "System" => st.current_system_password.clone(),
                _ => return Err(FsError::InvalidData),
            };
            (st.current_admin_password.clone(), current)
        };
        let args = build_args(&admin, &[password_type, &current, &new], &[])?;
        self.call_password(&args)?;
        let mut st = self.state.lock();
        if password_type == "Admin" {
            st.current_admin_password = new;
        } else {
            st.current_system_password = new;
        }
        Ok(())
    }
}

/// `init_bios_attributes`: every instance of one type's block until a
/// query fails. The first instance must exist (else `-ENODEV`); a
/// package too short or without a name is skipped, as is a name
/// already published in the same kset.
fn init_bios_attributes(
    bus: &dyn WmiBus,
    kind: Kind,
    taken: &mut Vec<String>,
    out: &mut Vec<(Kind, AttrData)>,
) -> Result<(), FsError> {
    let mut obj = bus.query_block(kind.guid(), 0).ok_or(FsError::NoDevice)?;
    let mut instance: u16 = 0;
    loop {
        let Some(elements) = package(&obj) else {
            return Err(eio());
        };
        let usable = elements.len() >= kind.min_elements()
            && matches!(elements.get(ATTR_NAME), Some(Value::String(s)) if !s.is_empty());
        if usable {
            let name = elem_str(elements, ATTR_NAME)?;
            if !taken.iter().any(|t| t == name) {
                taken.push(String::from(name));
                out.push((kind, populate(kind, instance as u8, elements)?));
            }
        }
        instance += 1;
        if instance > u8::MAX as u16 {
            break;
        }
        match bus.query_block(kind.guid(), instance as u8) {
            Some(next) => obj = next,
            None => break,
        }
    }
    Ok(())
}

/// The kobject name `kobject_set_name_vargs` makes of a setting name.
fn kobject_name(name: &str) -> String {
    name.replace('/', "!")
}

fn publish(drv: &Arc<DellSysman>) -> Result<(), FsError> {
    let dev = class::device_create(DEVICE_NAME)?;
    *drv.device.lock() = TcbArc::downgrade(&dev.device);

    // create_attributes_level_sysfs_files
    let (d, s) = (drv.clone(), drv.clone());
    attr_rw(
        &dev.attributes,
        "reset_bios",
        0o644,
        move || Ok(d.reset_bios_show()),
        move |b| s.reset_bios_store(b),
    );
    let d = drv.clone();
    attr_ro(&dev.attributes, "pending_reboot", move || {
        Ok(format!("{}\n", d.state.lock().pending_changes as i32))
    });

    for (i, (kind, data)) in drv.attrs.iter().enumerate() {
        let parent = if *kind == Kind::PasswordObject {
            &dev.authentication
        } else {
            &dev.attributes
        };
        let kobj = narf_filesystem::sysfs::get_or_create_child(
            parent,
            &kobject_name(&data.attribute_name),
        );
        let text = |v: &str| {
            let v = line(v);
            move || Ok(v.clone())
        };
        let num = |v: i32| {
            let v = format!("{}\n", v);
            move || Ok(v.clone())
        };
        if *kind == Kind::PasswordObject {
            let d = drv.clone();
            attr_ro(&kobj, "is_enabled", move || d.is_enabled_show(i));
            attr_ro(&kobj, "min_password_length", num(data.min));
            attr_ro(&kobj, "max_password_length", num(data.max));
            let s = drv.clone();
            attr_wo(&kobj, "current_password", move |b| {
                s.current_password_store(i, b)
            });
            let s = drv.clone();
            attr_wo(&kobj, "new_password", move |b| s.new_password_store(i, b));
            let role = match data.attribute_name.as_str() {
                "Admin" => Some("bios-admin"),
                "System" => Some("power-on"),
                _ => None,
            };
            attr_ro(&kobj, "role", move || role.map(line).ok_or_else(eio));
            attr_ro(&kobj, "mechanism", text("password"));
            continue;
        }
        attr_ro(
            &kobj,
            "display_name_language_code",
            text(&data.display_name_language_code),
        );
        attr_ro(&kobj, "display_name", text(&data.display_name));
        let (d, s) = (drv.clone(), drv.clone());
        attr_rw(
            &kobj,
            "current_value",
            0o600,
            move || d.current_value_show(i),
            move |b| s.current_value_store(i, b),
        );
        attr_ro(&kobj, "dell_modifier", text(&data.dell_modifier));
        match kind {
            Kind::Enumeration => {
                attr_ro(&kobj, "default_value", text(&data.default_value));
                attr_ro(
                    &kobj,
                    "dell_value_modifier",
                    text(&data.dell_value_modifier),
                );
                attr_ro(&kobj, "possible_values", text(&data.possible_values));
                attr_ro(&kobj, "type", text("enumeration"));
            }
            Kind::Integer => {
                attr_ro(&kobj, "default_value", num(data.int_default));
                attr_ro(&kobj, "min_value", num(data.min));
                attr_ro(&kobj, "max_value", num(data.max));
                attr_ro(&kobj, "scalar_increment", num(data.scalar_increment));
                attr_ro(&kobj, "type", text("integer"));
            }
            Kind::Str => {
                attr_ro(&kobj, "default_value", text(&data.default_value));
                attr_ro(&kobj, "min_length", num(data.min));
                attr_ro(&kobj, "max_length", num(data.max));
                attr_ro(&kobj, "type", text("string"));
            }
            Kind::PasswordObject => {}
        }
    }
    Ok(())
}

/// `sysman_init`'s platform check: a Dell / Alienware OEM string.
pub fn is_dell_system() -> bool {
    ["Dell System", "Alienware", "www.dell.com"]
        .iter()
        .any(|s| super::dmi_has_oem_string(s))
}

/// `sysman_init` (after the DMI check): both interfaces must be present,
/// then all four attribute blocks are read; any failure leaves nothing
/// registered.
pub fn probe(bus: Arc<dyn WmiBus>) -> Result<Arc<DellSysman>, FsError> {
    if !bus.has_guid(DELL_WMI_BIOS_ATTRIBUTES_INTERFACE_GUID)
        || !bus.has_guid(DELL_WMI_BIOS_PASSWORD_INTERFACE_GUID)
    {
        return Err(FsError::NoDevice);
    }
    if BOUND.lock().is_some() {
        return Err(FsError::AlreadyExists);
    }
    let mut attrs = Vec::new();
    let mut main_names = Vec::new();
    let mut auth_names = Vec::new();
    for kind in [Kind::Enumeration, Kind::Integer, Kind::Str] {
        init_bios_attributes(bus.as_ref(), kind, &mut main_names, &mut attrs)?;
    }
    init_bios_attributes(
        bus.as_ref(),
        Kind::PasswordObject,
        &mut auth_names,
        &mut attrs,
    )?;
    let drv = Arc::new(DellSysman {
        bus,
        gate: OpGate::new(()),
        state: IrqSafeSpinLock::new(State {
            current_admin_password: Secret::new(String::new()),
            current_system_password: Secret::new(String::new()),
            pending_changes: false,
            reset_option: None,
        }),
        attrs,
        device: IrqSafeSpinLock::new(TcbWeak::new()),
    });
    publish(&drv)?;
    *BOUND.lock() = Some(drv.clone());
    Ok(drv)
}

/// `sysman_exit`.
pub fn remove() {
    let bound = BOUND.lock().take();
    if let Some(drv) = bound {
        class::device_unregister(DEVICE_NAME);
        drv.wipe_secrets();
    }
}

/// Unbind for a smoke, whatever state an earlier one left.
#[doc(hidden)]
pub fn __test_reset() {
    let bound = BOUND.lock().take();
    if let Some(drv) = bound {
        drv.wipe_secrets();
    }
    class::device_unregister(DEVICE_NAME);
}
