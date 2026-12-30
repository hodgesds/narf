// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! power_supply extensions: the charge-control properties a platform
//! driver adds to an ACPI battery, and the battery list its hooks follow.
//!
//! Ports, from Linux drivers/power/supply:
//!
//! - power_supply_core.c `power_supply_register_extension` /
//!   `power_supply_unregister_extension` (a [`PowerSupplyExt`] adds
//!   properties to a supply; a name or property clash is EEXIST);
//! - power_supply_sysfs.c `power_supply_format_property`,
//!   `power_supply_store_property`, `power_supply_show_enum_with_available`,
//!   `power_supply_charge_behaviour_show/parse`,
//!   `power_supply_charge_types_show/parse`, `power_supply_match_string`
//!   and the uevent lines (`add_prop_uevent`), for
//!   `charge_control_start_threshold`, `charge_control_end_threshold`,
//!   `charge_behaviour` and `charge_types`.
//!
//! The battery list ([`battery_published`], [`subscribe_batteries`]) is
//! what `drivers/acpi/battery.c` keeps as `acpi_battery_list` for its
//! hooks; the hook registry itself (`battery_hook_register`) lives with
//! the platform drivers (`narf_drivers_platform::battery`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_fallible_attr, kobject_add_writable_attr, kobject_emit_uevent,
    kobject_remove_attr, Kobject,
};
use narf_filesystem::{FsError, UeventAction};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbWeak;
use narf_lib::tcb_arena::{TcbString, TcbVec};

// ── Properties and their text values ──────────────────────────────────

/// The extension properties NARF's battery hooks provide
/// (`enum power_supply_property` members).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Prop {
    ChargeControlStartThreshold,
    ChargeControlEndThreshold,
    ChargeBehaviour,
    ChargeTypes,
    /// `POWER_SUPPLY_PROP_TEMP`, in tenths of a degree Celsius.
    Temp,
}

impl Prop {
    /// The sysfs attribute name (`POWER_SUPPLY_ATTR` lower-cased).
    pub fn attr(self) -> &'static str {
        match self {
            Prop::ChargeControlStartThreshold => "charge_control_start_threshold",
            Prop::ChargeControlEndThreshold => "charge_control_end_threshold",
            Prop::ChargeBehaviour => "charge_behaviour",
            Prop::ChargeTypes => "charge_types",
            Prop::Temp => "temp",
        }
    }

    /// The uevent key suffix (`POWER_SUPPLY_<NAME>`).
    fn uevent_name(self) -> &'static str {
        match self {
            Prop::ChargeControlStartThreshold => "CHARGE_CONTROL_START_THRESHOLD",
            Prop::ChargeControlEndThreshold => "CHARGE_CONTROL_END_THRESHOLD",
            Prop::ChargeBehaviour => "CHARGE_BEHAVIOUR",
            Prop::ChargeTypes => "CHARGE_TYPES",
            Prop::Temp => "TEMP",
        }
    }

    /// `ps_attr->text_values` (empty for an integer property).
    fn text_values(self) -> &'static [&'static str] {
        match self {
            Prop::ChargeBehaviour => &CHARGE_BEHAVIOUR_TEXT,
            Prop::ChargeTypes => &CHARGE_TYPE_TEXT,
            _ => &[],
        }
    }
}

/// `POWER_SUPPLY_CHARGE_BEHAVIOUR_TEXT`.
pub const CHARGE_BEHAVIOUR_TEXT: [&str; 4] = [
    "auto",
    "inhibit-charge",
    "inhibit-charge-awake",
    "force-discharge",
];
pub const CHARGE_BEHAVIOUR_AUTO: i32 = 0;
pub const CHARGE_BEHAVIOUR_INHIBIT_CHARGE: i32 = 1;
pub const CHARGE_BEHAVIOUR_INHIBIT_CHARGE_AWAKE: i32 = 2;
pub const CHARGE_BEHAVIOUR_FORCE_DISCHARGE: i32 = 3;

/// `POWER_SUPPLY_CHARGE_TYPE_TEXT`.
pub const CHARGE_TYPE_TEXT: [&str; 9] = [
    "Unknown",
    "N/A",
    "Trickle",
    "Fast",
    "Standard",
    "Adaptive",
    "Custom",
    "Long Life",
    "Bypass",
];
pub const CHARGE_TYPE_TRICKLE: i32 = 2;
pub const CHARGE_TYPE_FAST: i32 = 3;
pub const CHARGE_TYPE_STANDARD: i32 = 4;
pub const CHARGE_TYPE_ADAPTIVE: i32 = 5;
pub const CHARGE_TYPE_CUSTOM: i32 = 6;
pub const CHARGE_TYPE_LONGLIFE: i32 = 7;

/// `BIT(value)` for an available-values mask.
pub const fn bit(value: i32) -> u32 {
    1 << value
}

/// `sysfs_streq`: equal, ignoring one trailing newline on either side.
fn sysfs_streq(a: &str, b: &str) -> bool {
    a.strip_suffix('\n').unwrap_or(a) == b.strip_suffix('\n').unwrap_or(b)
}

/// `power_supply_show_enum_with_available`: the available labels with the
/// active one bracketed, spaces escaped to `_`; EINVAL when the active
/// value is not among the available ones.
pub fn show_enum_with_available(
    labels: &[&str],
    available: u32,
    value: i32,
) -> Result<String, FsError> {
    let mut out = String::new();
    let mut matched = false;
    for (i, label) in labels.iter().enumerate() {
        if available & (1 << i) == 0 {
            continue;
        }
        let label = label.replace(' ', "_");
        if i as i32 == value {
            out.push_str(&format!("[{label}] "));
            matched = true;
        } else {
            out.push_str(&format!("{label} "));
        }
    }
    if !matched {
        return Err(FsError::InvalidData);
    }
    out.pop();
    out.push('\n');
    Ok(out)
}

/// `power_supply_match_string`: an exact label, else the label with its
/// spaces written as `_`.
fn match_string(labels: &[&str], s: &str) -> Option<usize> {
    labels.iter().position(|l| sysfs_streq(l, s)).or_else(|| {
        labels
            .iter()
            .position(|l| sysfs_streq(&l.replace(' ', "_"), s))
    })
}

/// `power_supply_charge_behaviour_show`.
pub fn charge_behaviour_show(available: u32, current: i32) -> Result<String, FsError> {
    show_enum_with_available(&CHARGE_BEHAVIOUR_TEXT, available, current)
}

/// `power_supply_charge_behaviour_parse`: EINVAL for an unknown or
/// unavailable behaviour.
pub fn charge_behaviour_parse(available: u32, buf: &str) -> Result<i32, FsError> {
    match CHARGE_BEHAVIOUR_TEXT
        .iter()
        .position(|l| sysfs_streq(l, buf))
    {
        Some(i) if available & (1 << i) != 0 => Ok(i as i32),
        _ => Err(FsError::InvalidData),
    }
}

/// `power_supply_charge_types_show`.
pub fn charge_types_show(available: u32, current: i32) -> Result<String, FsError> {
    show_enum_with_available(&CHARGE_TYPE_TEXT, available, current)
}

/// `power_supply_charge_types_parse`.
pub fn charge_types_parse(available: u32, buf: &str) -> Result<i32, FsError> {
    match match_string(&CHARGE_TYPE_TEXT, buf) {
        Some(i) if available & (1 << i) != 0 => Ok(i as i32),
        _ => Err(FsError::InvalidData),
    }
}

/// `_kstrtoull(s, 10)`: decimal digits, one trailing newline; EINVAL
/// for anything else, ERANGE on overflow.
fn kstrto_digits(buf: &str) -> Result<u64, FsError> {
    let s = buf.strip_suffix('\n').unwrap_or(buf);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FsError::InvalidData);
    }
    s.bytes()
        .try_fold(0u64, |acc, b| {
            acc.checked_mul(10)?.checked_add(u64::from(b - b'0'))
        })
        .ok_or(FsError::OutOfRange)
}

/// `kstrtoul(buf, 10)`: an optional leading `+`.
pub fn kstrtoul(buf: &str) -> Result<u64, FsError> {
    kstrto_digits(buf.strip_prefix('+').unwrap_or(buf))
}

/// `kstrtouint(buf, 10)`.
pub fn kstrtouint(buf: &str) -> Result<u32, FsError> {
    u32::try_from(kstrtoul(buf)?).map_err(|_| FsError::OutOfRange)
}

/// `kstrtol(buf, 10)`: an optional leading `-` or `+`.
pub fn kstrtol(buf: &str) -> Result<i64, FsError> {
    match buf.strip_prefix('-') {
        Some(rest) => {
            let v = kstrto_digits(rest)?;
            if v > 1 << 63 {
                return Err(FsError::OutOfRange);
            }
            Ok((v as i64).wrapping_neg())
        }
        None => i64::try_from(kstrtoul(buf)?).map_err(|_| FsError::OutOfRange),
    }
}

/// `kstrtoint(buf, 10)`.
pub fn kstrtoint(buf: &str) -> Result<i32, FsError> {
    i32::try_from(kstrtol(buf)?).map_err(|_| FsError::OutOfRange)
}

// ── Extensions ────────────────────────────────────────────────────────

/// `struct power_supply_ext`: properties a driver adds to a supply.
/// Errors are the property's errno as an [`FsError`] (ENODEV is
/// `NoDevice`, EIO `Io`-like, EINVAL `InvalidData`).
pub trait PowerSupplyExt: Send + Sync {
    /// `ext->name`; also the `extensions/` link name.
    fn name(&self) -> &'static str;
    /// `ext->properties`.
    fn properties(&self) -> &[Prop];
    /// `ext->charge_behaviours`: the available `CHARGE_BEHAVIOUR_*` bits.
    fn charge_behaviours(&self) -> u32 {
        0
    }
    /// `ext->charge_types`: the available `CHARGE_TYPE_*` bits.
    fn charge_types(&self) -> u32 {
        0
    }
    /// `ext->get_property` for supply `supply`.
    fn get_property(&self, supply: &str, prop: Prop) -> Result<i32, FsError>;
    /// `ext->set_property`.
    fn set_property(&self, supply: &str, prop: Prop, value: i32) -> Result<(), FsError>;
    /// `ext->property_is_writeable`.
    fn property_is_writeable(&self, supply: &str, prop: Prop) -> bool;
}

struct Supply {
    name: TcbString,
    path: TcbString,
    kobj: TcbWeak<Kobject>,
    exts: TcbVec<TcbArc<dyn PowerSupplyExt>>,
}

static SUPPLIES: IrqSafeSpinLock<TcbVec<Supply>> = IrqSafeSpinLock::new(TcbVec::new());

/// A published ACPI battery, as its hooks see it (`struct power_supply`).
#[derive(Clone)]
pub struct PublishedBattery {
    /// `psy->desc->name`, e.g. `BAT0`.
    pub name: String,
    /// The battery's ACPI namespace path.
    pub path: String,
    /// `/sys/class/power_supply/<name>`.
    pub kobj: TcbArc<Kobject>,
}

impl core::fmt::Debug for PublishedBattery {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PublishedBattery")
            .field("name", &self.name)
            .field("path", &self.path)
            .finish()
    }
}

/// Who follows the battery list: the hook registry
/// (`battery_hook_add_battery` / `battery_hook_remove_battery`).
#[derive(Copy, Clone, Debug)]
pub struct BatteryListener {
    /// A battery was published (`sysfs_add_battery`).
    pub added: fn(&PublishedBattery),
    /// A battery is going away (`sysfs_remove_battery`), before its
    /// extensions are dropped.
    pub removed: fn(&PublishedBattery),
}

static LISTENERS: IrqSafeSpinLock<TcbVec<BatteryListener>> = IrqSafeSpinLock::new(TcbVec::new());

/// The ACPI battery driver published `name` (`sysfs_add_battery` then
/// `battery_hook_add_battery`): record it, create its `extensions`
/// group, and tell the hook registry.
pub fn battery_published(name: &str, path: &str, kobj: &TcbArc<Kobject>) {
    // `power_supply_extension_group`: present on every supply.
    let _ = get_or_create_child(kobj, "extensions");
    SUPPLIES.lock().push(Supply {
        name: TcbString::copy_from_str(name),
        path: TcbString::copy_from_str(path),
        kobj: TcbArc::downgrade(kobj),
        exts: TcbVec::new(),
    });
    let battery = PublishedBattery {
        name: String::from(name),
        path: String::from(path),
        kobj: kobj.clone(),
    };
    let listeners: Vec<BatteryListener> = LISTENERS.lock().iter().copied().collect();
    for listener in listeners {
        (listener.added)(&battery);
    }
}

/// The battery `name` is going away (`sysfs_remove_battery`): its hooks
/// are told first, then any extension still registered is dropped.
pub fn battery_unpublished(name: &str) {
    let Some(battery) = batteries().into_iter().find(|b| b.name == name) else {
        return;
    };
    let listeners: Vec<BatteryListener> = LISTENERS.lock().iter().copied().collect();
    for listener in listeners {
        (listener.removed)(&battery);
    }
    let names: Vec<&'static str> = SUPPLIES
        .lock()
        .iter()
        .find(|s| s.name.as_str() == name)
        .map(|s| s.exts.iter().map(|e| e.name()).collect())
        .unwrap_or_default();
    for ext in names {
        unregister_extension(name, ext);
    }
    SUPPLIES.lock().retain(|s| s.name.as_str() != name);
}

/// The batteries published so far, newest first (`acpi_battery_list`
/// order: `list_add` puts each new battery at the head).
pub fn batteries() -> Vec<PublishedBattery> {
    SUPPLIES
        .lock()
        .iter()
        .rev()
        .filter_map(|s| {
            Some(PublishedBattery {
                name: String::from(s.name.as_str()),
                path: String::from(s.path.as_str()),
                kobj: s.kobj.upgrade()?,
            })
        })
        .collect()
}

/// Follow the battery list from now on.
pub fn subscribe_batteries(listener: BatteryListener) {
    LISTENERS.lock().push(listener);
}

/// `-EIO` for property callbacks.
pub fn eio() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

/// `power_supply_register_extension`: EEXIST when an extension of the
/// same name or one providing any of the same properties is already
/// registered on `supply`; EINVAL without properties; ENODEV for an
/// unknown supply.
pub fn register_extension(supply: &str, ext: TcbArc<dyn PowerSupplyExt>) -> Result<(), FsError> {
    if ext.properties().is_empty() {
        return Err(FsError::InvalidData);
    }
    narf_memory::debug_assert_shared(&*ext);
    let kobj = {
        let mut supplies = SUPPLIES.lock();
        let s = supplies
            .iter_mut()
            .find(|s| s.name.as_str() == supply)
            .ok_or(FsError::NoDevice)?;
        let clash = s.exts.iter().any(|e| {
            e.name() == ext.name() || e.properties().iter().any(|p| ext.properties().contains(p))
        });
        if clash {
            return Err(FsError::AlreadyExists);
        }
        let kobj = s.kobj.upgrade().ok_or(FsError::NoDevice)?;
        s.exts.push(ext.clone());
        kobj
    };
    for &prop in ext.properties() {
        add_property_attr(&kobj, supply, &ext, prop);
    }
    // LINUX-GAP: `extensions/<name>` links to the extension's device;
    // the platform drivers have no device node in NARF's sysfs to link.
    kobject_emit_uevent(&kobj, UeventAction::Change); // power_supply_changed
    Ok(())
}

/// `power_supply_unregister_extension`.
pub fn unregister_extension(supply: &str, ext_name: &str) {
    let removed = {
        let mut supplies = SUPPLIES.lock();
        let Some(s) = supplies.iter_mut().find(|s| s.name.as_str() == supply) else {
            return;
        };
        let Some(i) = s.exts.iter().position(|e| e.name() == ext_name) else {
            return;
        };
        let ext = s.exts.remove(i);
        s.kobj.upgrade().map(|k| (k, ext))
    };
    if let Some((kobj, ext)) = removed {
        for &prop in ext.properties() {
            kobject_remove_attr(&kobj, prop.attr());
        }
        kobject_emit_uevent(&kobj, UeventAction::Change); // power_supply_changed
    }
}

/// `power_supply_format_property(uevent = false)`.
pub fn format_property(
    ext: &dyn PowerSupplyExt,
    supply: &str,
    prop: Prop,
) -> Result<String, FsError> {
    let value = ext.get_property(supply, prop)?;
    match prop {
        Prop::ChargeBehaviour => charge_behaviour_show(ext.charge_behaviours(), value),
        Prop::ChargeTypes => charge_types_show(ext.charge_types(), value),
        _ => Ok(format!("{value}\n")),
    }
}

/// `power_supply_store_property`: a text value of an enum property, else
/// a decimal integer, handed to the extension.
pub fn store_property(
    ext: &dyn PowerSupplyExt,
    supply: &str,
    prop: Prop,
    buf: &[u8],
) -> Result<(), FsError> {
    let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let value = match match_string(prop.text_values(), s) {
        Some(i) => i as i32,
        // `kstrtol`, then `propval.intval = long_val` (truncating).
        None => kstrtol(s)? as i32,
    };
    ext.set_property(supply, prop, value)
}

fn add_property_attr(kobj: &Kobject, supply: &str, ext: &TcbArc<dyn PowerSupplyExt>, prop: Prop) {
    // Mode 0444, plus 0200 when writeable (`power_supply_attr_is_visible`).
    if ext.property_is_writeable(supply, prop) {
        let store_ext = ext.clone();
        let store_supply = String::from(supply);
        kobject_add_writable_attr(kobj, prop.attr(), String::new, move |buf| {
            store_property(store_ext.as_ref(), &store_supply, prop, buf)
        });
    }
    // The read errno (`-ENODEV`, `-EIO`, `-EINVAL`) reaches the reader.
    let ext = ext.clone();
    let supply = String::from(supply);
    kobject_add_fallible_attr(kobj, prop.attr(), move || {
        format_property(ext.as_ref(), &supply, prop)
    });
}

/// The extension properties' uevent lines for `supply` (`add_prop_uevent`
/// with `uevent = true`: an enum is its bare label, unescaped; a property
/// whose read fails is left out).
pub fn uevent_lines(supply: &str) -> String {
    let exts: Vec<TcbArc<dyn PowerSupplyExt>> = SUPPLIES
        .lock()
        .iter()
        .find(|s| s.name.as_str() == supply)
        .map(|s| s.exts.iter().cloned().collect())
        .unwrap_or_default();
    let mut out = String::new();
    for ext in exts {
        for &prop in ext.properties() {
            let Ok(value) = ext.get_property(supply, prop) else {
                continue;
            };
            let text = prop.text_values();
            let shown = match usize::try_from(value) {
                Ok(i) if i < text.len() => String::from(text[i]),
                _ => format!("{value}"),
            };
            out.push_str(&format!("POWER_SUPPLY_{}={shown}\n", prop.uevent_name()));
        }
    }
    out
}

#[cfg(feature = "kernel-test")]
#[path = "power_supply_ext_tests.rs"]
mod tests;
