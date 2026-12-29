// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! sysfs bridge — `/sys/class/hwmon/hwmon<N>/` population.
//!
//! For each device registered in [`crate::registry::devices()`] this
//! module creates one kobject under `/sys/class/hwmon/` and attaches
//! the standard hwmon attributes defined in
//! `Documentation/hwmon/sysfs-interface` (Linux 6.9):
//!
//! - `name`             — chip name, e.g. `"k10temp\n"`
//! - `temp<i>_input`   — temperature in millidegrees C
//! - `temp<i>_label`   — human label, e.g. `"Tdie\n"` (unless the device
//!   says the channel has none)
//! - `temp<i>_{enable,lcrit,min,max,max_hyst,crit}` and
//!   `temp<i>_{lcrit,min,max,crit}_alarm` — each only when the device
//!   publishes it ([`HwmonDevice::temp_attr_mode`]), read-only or writable
//! - `fan<i>_input`    — tachometer reading in RPM
//! - `fan<i>_label`    — fan label
//! - `pwm<i>`          — writable fan duty 0–255 (only for channels the
//!   device can actually control; paired with `fan<i>`)
//! - `in<i>_input`     — voltage input in millivolts
//! - `in<i>_label`     — voltage label
//! - `curr<i>_input`   — current input in milliamps
//! - `curr<i>_label`   — current label
//! - `power<i>_input`  — power input in microwatts
//! - `power<i>_label`  — power label
//! - `humidity<i>_input` — relative humidity in milli-percent
//! - `humidity<i>_label` — humidity label
//! - `update_interval` — milliseconds between hardware reads, only
//!   for devices that publish one ([`HwmonDevice::update_interval_mode`]),
//!   read-only or writable as the device says
//!
//! ## Thresholds, alarms and enable
//!
//! The temperature attributes beyond `_input`/`_label` follow Linux's
//! `hwmon_ops`: the device's [`HwmonDevice::temp_attr_mode`] decides
//! which exist and whether they are writable (`is_visible`),
//! [`HwmonDevice::read_temp_attr`] renders them and
//! [`HwmonDevice::write_temp_attr`] stores them. A limit is therefore
//! always the hardware's own (a Tjmax MSR, a programmed limit register),
//! never a bridge-invented constant (#909). Shows re-read live, so a
//! failed read renders empty under the same rule as a failed sensor
//! read below. Stores parse the buffer as Linux `kstrtol` does
//! (`-EINVAL` / `-ERANGE`) and return the driver's errno.
//!
//! ## Fan control
//!
//! For each fan channel the device marks controllable
//! ([`HwmonDevice::supports_fan_control`]), `pwm<i>` is a writable
//! attribute: reading it returns the current duty from
//! [`HwmonDevice::read_pwm`] (empty when unreadable), and writing a
//! decimal duty in 0–255 drives [`HwmonDevice::set_fan`] — the
//! userspace production caller for fan control. Channels without a
//! real driver behind them get no `pwm<i>` attribute at all, so a
//! published control is never a dead end. The in-kernel caller is
//! the thermal governor (see `crate::cooling`).
//!
//! ## Failed reads
//!
//! When a device read fails (`read_temp` / `read_fan` / `read_voltage`
//! returns `None`) the corresponding `*_input` attribute renders an
//! empty value through this bridge's infallible show callback. A genuine
//! zero reading renders as `"0\n"`. Drivers with a device error to propagate
//! can register a fallible text attribute in sysfs.
//!
//! Linux references:
//! - `drivers/hwmon/hwmon.c:597`  `hwmon_device_register_with_info`
//! - `Documentation/hwmon/sysfs-interface` attribute naming convention
//! - `fs/sysfs/file.c:413`        `sysfs_create_file`
//!
//! ## Numbering
//!
//! `hwmon<N>` is the device's `registry::HwmonId` (Linux `hwmon_ida`):
//! the lowest id free when it registered, so in probe order without
//! removals (typically k10temp=0, coretemp=1, nct6775=2, dell_smm=3 on a
//! Dell/AMD laptop), and an unregistered device's number is reused.
//!
//! ## Late registration and removal
//!
//! The bridge runs once at Stage::Late; a device registered after it
//! (a PCI function probed later, a hot-plugged NIC) gets its node at
//! registration, and `registry::unregister_device` removes it. Each
//! node announces itself like Linux `device_add` / `device_del`: a
//! KOBJ_ADD uevent once its attributes exist, a KOBJ_REMOVE before it
//! goes (`SUBSYSTEM=hwmon`, `DEVPATH=/class/hwmon/hwmon<N>`).
//!
//! Within each device, channels are numbered as Linux's
//! `hwmon_attr_base` does: `in` (and `intrusion`) from 0, every other
//! type from 1:
//! - temperature labels → `temp1_*`, `temp2_*`, ...
//! - fan labels         → `fan1_*`, `fan2_*`, ...
//! - voltage labels     → `in0_*`, `in1_*`, ...
//! - current labels     → `curr1_*`, `curr2_*`, ...
//! - power labels       → `power1_*`, `power2_*`, ...
//! - humidity labels    → `humidity1_*`, `humidity2_*`, ...
//!
//! ## String interning
//!
//! `kobject_add_attr` requires `&'static str` keys.  Dynamically-generated
//! names (e.g. `"temp3_input"`) are interned once via `Box::leak` during
//! bridge init — this is acceptable in a kernel init path.

#![allow(clippy::format_collect)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use narf_filesystem::sysfs::{
    class_device_register, class_register, kobject_add_attr, kobject_add_writable_attr,
    kobject_emit_uevent,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;

use crate::registry::HwmonId;
use crate::HwmonDevice;
use narf_lib::tcb_arena::TcbArc;

// ── Label classification ──────────────────────────────────────────────

/// Decide which sysfs attribute group a label belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum LabelKind {
    Temp,
    Fan,
    Voltage,
    Current,
    Power,
    Humidity,
}

/// Classify a label by probing the device for each sensor type.
///
/// We try `read_temp` first, then `read_fan`, then `read_voltage`.
/// If none of them have this label recognised (all return `None`),
/// we fall back to heuristics on the label string itself — k10temp
/// and coretemp labels (Tctl, Tdie, Core0 …) start with `'T'` or
/// `'C'` which map to temperature.
fn classify_label(dev: &dyn HwmonDevice, label: &str) -> Option<LabelKind> {
    // Heuristic first: nct6775 and dell_smm use systematic prefixes.
    if label.starts_with("temp")
        || label.starts_with('T')
        || label.starts_with("Core")
        || label.starts_with("Package")
        || matches!(label, "cpu" | "gpu" | "hdd" | "ambient")
        // Linux driver labels such as atlantic's "PHY Temperature" /
        // "MAC Temperature" (aq_drvinfo.c).
        || label.ends_with("Temperature")
    {
        return Some(LabelKind::Temp);
    }
    if label.starts_with("fan") {
        return Some(LabelKind::Fan);
    }
    // `pwm<n>` is a fan-control output, not a voltage input — it is
    // driven through `HwmonDevice::set_fan`, not read as an `in<n>`
    // attribute, so it is deliberately not classified here.
    if label.starts_with("in") {
        return Some(LabelKind::Voltage);
    }
    if label.starts_with("curr") {
        return Some(LabelKind::Current);
    }
    if label.starts_with("power") {
        return Some(LabelKind::Power);
    }
    if label.starts_with("humidity") {
        return Some(LabelKind::Humidity);
    }
    // Fall back to probing — `None` return from read_* still classifies
    // by whether the device *knows* the label (returns Some or None based
    // on label recognition, not just "no hardware").
    //
    // We use a marker sentinel: drivers return `None` for unknown labels,
    // but we can't distinguish "known but hardware not ready" from "unknown".
    // Use the presence in list_labels() as the authority; this branch is
    // only reached if the prefix heuristics above didn't fire.
    let _ = dev; // available for future extension
    None
}

/// The device's temperature channels in `temp<n>` order: channel `j` is
/// `temp<j+1>` (the thermal-zone sensor index of `hwmon_thermal_add_sensor`).
pub(crate) fn temp_labels(dev: &dyn HwmonDevice) -> alloc::vec::Vec<&str> {
    dev.list_labels()
        .into_iter()
        .filter(|l| classify_label(dev, l) == Some(LabelKind::Temp))
        .collect()
}

// ── Attr name interning ───────────────────────────────────────────────

/// Strings already interned (attribute names and labels are few and
/// repeat across devices and re-registrations).
static INTERNED: narf_lib::sync::SharedRegistryLock<alloc::vec::Vec<&'static str>> =
    narf_lib::sync::SharedRegistryLock::new(alloc::vec::Vec::new());

/// Intern a dynamically-generated attribute name as `&'static str`.
///
/// Leaks a small heap allocation once per distinct string, so devices
/// registered and unregistered after boot reuse the names instead of
/// leaking more. Total size: ≲ 512 bytes for a fully-populated 4-device
/// system.
fn intern(s: String) -> &'static str {
    let mut g = INTERNED.lock();
    if let Some(hit) = g.iter().find(|i| **i == s) {
        return hit;
    }
    let leaked: &'static str = Box::leak(s.into_boxed_str());
    g.push(leaked);
    leaked
}

// ── Bridge entry point ────────────────────────────────────────────────

/// Populate `/sys/class/hwmon/hwmon<N>/` for every device in the
/// hwmon registry (`N` is the device's [`HwmonId`]).
///
/// Called from a `Stage::Late` initcall (after all `Stage::Subsys` driver
/// probes have completed). From then on a device registered later is
/// published by `registry::register_device` ([`publish_device`]) and an
/// unregistered one removed ([`unpublish_device`]), as Linux
/// `hwmon_device_register_with_info` / `hwmon_device_unregister` add and
/// remove the class device whenever a driver calls them.
///
/// Linux ref: `hwmon_device_register_with_info` (drivers/hwmon/hwmon.c:597).
pub fn populate_hwmon_class() {
    let class_hwmon = class_register("hwmon");
    crate::registry::mark_bridge_ready();
    for (id, dev) in crate::registry::devices_with_ids() {
        populate_one_device(class_hwmon.clone(), id.0 as usize, dev);
    }
}

/// A device registered after [`populate_hwmon_class`] ran: its
/// `hwmon<id>` node (Linux `__hwmon_device_register` → `device_register`).
pub(crate) fn publish_device(id: HwmonId, dev: Arc<dyn HwmonDevice + Send + Sync>) {
    populate_one_device(class_register("hwmon"), id.0 as usize, dev);
}

/// The published `hwmon<id>` node, if the bridge made one.
pub(crate) fn device_kobject(id: HwmonId) -> Option<TcbArc<narf_filesystem::sysfs::Kobject>> {
    narf_filesystem::sysfs::sysfs_root()
        .get_child("class")?
        .get_child("hwmon")?
        .get_child(&format!("hwmon{}", id.0))
}

/// Linux `hwmon_device_unregister` → `device_unregister` → `device_del`:
/// the KOBJ_REMOVE uevent, then the `hwmon<id>` node goes (its attribute
/// closures, and with them the device references they hold, go with it).
pub(crate) fn unpublish_device(id: HwmonId) {
    let class_hwmon = class_register("hwmon");
    let name = format!("hwmon{}", id.0);
    if let Some(kobj) = class_hwmon.get_child(&name) {
        kobject_emit_uevent(&kobj, UeventAction::Remove);
    }
    class_hwmon.remove_child(&name);
}

/// Build `/sys/class/hwmon/hwmon<idx>/` for a single device.
fn populate_one_device(
    class_hwmon: TcbArc<narf_filesystem::sysfs::Kobject>,
    idx: usize,
    dev: Arc<dyn HwmonDevice + Send + Sync>,
) {
    // e.g. "hwmon0", "hwmon1"
    let node_name = format!("hwmon{}", idx);
    let kobj = class_device_register(class_hwmon, &node_name);

    // `name` attr — chip name.
    // Linux: hwmon_dev_attr_name (drivers/hwmon/hwmon.c:408).
    {
        let dev2 = dev.clone();
        kobject_add_attr(&kobj, "name", move || format!("{}\n", dev2.name()));
    }

    // `update_interval` — only where the chip has the feature
    // (Linux `HWMON_C_UPDATE_INTERVAL`; every hwmon entry except
    // `name` is optional and created only if the chip has it).
    // Shows read live and render empty on a failed read; stores
    // parse with `kstrtol` and pass the driver's errno through,
    // exactly as the temperature attributes below.
    if let Some(mode) = dev.update_interval_mode() {
        let dev_show = dev.clone();
        let show = move || match dev_show.read_update_interval_ms() {
            Some(ms) => format!("{}\n", ms),
            None => String::new(),
        };
        match mode {
            crate::AttrMode::ReadOnly => kobject_add_attr(&kobj, "update_interval", show),
            crate::AttrMode::ReadWrite => {
                let dev_store = dev.clone();
                kobject_add_writable_attr(&kobj, "update_interval", show, move |buf| {
                    let value = kstrtol(buf)?;
                    dev_store
                        .write_update_interval_ms(value)
                        .map_err(hwmon_error_to_fs)
                });
            }
        }
    }

    // Sort labels into buckets.
    let labels = dev.list_labels();
    let mut temp_idx: u32 = 1;
    let mut fan_idx: u32 = 1;
    // `hwmon_attr_base(hwmon_in)` is 0.
    let mut in_idx: u32 = 0;
    let mut curr_idx: u32 = 1;
    let mut power_idx: u32 = 1;
    let mut humidity_idx: u32 = 1;

    for label in labels {
        let kind = match classify_label(dev.as_ref(), label) {
            Some(k) => k,
            None => continue,
        };

        match kind {
            LabelKind::Temp => {
                add_temp_attrs(&kobj, dev.clone(), label, temp_idx);
                temp_idx += 1;
            }
            LabelKind::Fan => {
                add_fan_attrs(&kobj, dev.clone(), label, fan_idx);
                // pwm<n> pairs with fan<n> (Linux hwmon convention)
                // and exists only where the device can really drive
                // the channel.
                if dev.supports_fan_control(label) {
                    add_pwm_attr(&kobj, dev.clone(), label, fan_idx);
                }
                fan_idx += 1;
            }
            LabelKind::Voltage => {
                add_voltage_attrs(&kobj, dev.clone(), label, in_idx);
                in_idx += 1;
            }
            LabelKind::Current => {
                add_current_attrs(&kobj, dev.clone(), label, curr_idx);
                curr_idx += 1;
            }
            LabelKind::Power => {
                add_power_attrs(&kobj, dev.clone(), label, power_idx);
                power_idx += 1;
            }
            LabelKind::Humidity => {
                add_humidity_attrs(&kobj, dev.clone(), label, humidity_idx);
                humidity_idx += 1;
            }
        }
    }

    // Linux `device_add`: the attribute groups exist before the
    // KOBJ_ADD uevent (`ACTION=add`, `DEVPATH=/class/hwmon/hwmon<N>`,
    // `SUBSYSTEM=hwmon`), so a udev rule reading `name` sees it.
    kobject_emit_uevent(&kobj, UeventAction::Add);
}

// ── Per-sensor attribute builders ─────────────────────────────────────

/// Add `temp<n>_input`, `temp<n>_label` (and optionally `_max`/`_crit`)
/// to `kobj`.
///
/// Linux ref: `SENSOR_DEVICE_ATTR` macro pattern, `hwmon_temp_input`
/// (drivers/hwmon/hwmon.c:168).
fn add_temp_attrs(
    kobj: &narf_filesystem::sysfs::Kobject,
    dev: Arc<dyn HwmonDevice + Send + Sync>,
    label: &str,
    n: u32,
) {
    let label_owned: &'static str = intern(String::from(label));

    // temp<n>_input
    {
        let attr_name = intern(format!("temp{}_input", n));
        let dev2 = dev.clone();
        kobject_add_attr(kobj, attr_name, move || {
            match dev2.read_temp(label_owned) {
                Some(mc) => format!("{}\n", mc),
                // Failed read: render empty, never a fabricated 0
                // (see the module docs, "Failed reads").
                None => String::new(),
            }
        });
    }

    // temp<n>_label — only for channels that carry one (HWMON_T_LABEL).
    if dev.temp_label_visible(label_owned) {
        let attr_name = intern(format!("temp{}_label", n));
        kobject_add_attr(kobj, attr_name, move || format!("{}\n", label_owned));
    }

    // temp<n>_{enable,lcrit,min,max,crit,*_alarm} — exactly the
    // attributes the device's `temp_attr_mode` reports (#909: a limit
    // or alarm is the hardware's own, never an invented constant).
    // Shows read live and render empty on a failed read; stores parse
    // with `kstrtol` and pass the driver's errno through.
    // Linux: hwmon_attr_show / hwmon_attr_store (drivers/hwmon/hwmon.c).
    for attr in crate::TempAttr::ALL {
        let Some(mode) = dev.temp_attr_mode(label_owned, attr) else {
            continue;
        };
        let attr_name = intern(format!("temp{}_{}", n, attr.suffix()));
        let dev_show = dev.clone();
        let show = move || match dev_show.read_temp_attr(label_owned, attr) {
            Some(v) => format!("{}\n", v),
            None => String::new(),
        };
        match mode {
            crate::AttrMode::ReadOnly => kobject_add_attr(kobj, attr_name, show),
            crate::AttrMode::ReadWrite => {
                let dev_store = dev.clone();
                kobject_add_writable_attr(kobj, attr_name, show, move |buf| {
                    let value = kstrtol(buf)?;
                    dev_store
                        .write_temp_attr(label_owned, attr, value)
                        .map_err(hwmon_error_to_fs)
                });
            }
        }
    }
}

/// Linux `kstrtol(buf, 10, &val)` (lib/kstrtox.c) over a sysfs store
/// buffer: an optional `+`/`-`, decimal digits, at most one trailing
/// newline, ending at the first NUL. No digits or trailing junk is
/// `-EINVAL`; a value outside `long` is `-ERANGE`.
pub(crate) fn kstrtol(buf: &[u8]) -> Result<i64, FsError> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = &buf[..end];
    let (negative, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let mut acc: u64 = 0;
    let mut overflow = false;
    let mut n = 0usize;
    for &c in digits {
        if !c.is_ascii_digit() {
            break;
        }
        match acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(c - b'0')))
        {
            Some(v) => acc = v,
            None => overflow = true,
        }
        n += 1;
    }
    if overflow {
        return Err(FsError::OutOfRange);
    }
    if n == 0 {
        return Err(FsError::InvalidData);
    }
    let mut rest = &digits[n..];
    if rest.first() == Some(&b'\n') {
        rest = &rest[1..];
    }
    if !rest.is_empty() {
        return Err(FsError::InvalidData);
    }
    if negative {
        if acc > 1u64 << 63 {
            return Err(FsError::OutOfRange);
        }
        Ok((acc as i64).wrapping_neg())
    } else {
        i64::try_from(acc).map_err(|_| FsError::OutOfRange)
    }
}

/// The errno each [`crate::HwmonError`] stands for, as an `FsError`.
fn hwmon_error_to_fs(e: crate::HwmonError) -> FsError {
    use crate::HwmonError;
    match e {
        HwmonError::InvalidValue => FsError::InvalidData, // EINVAL
        HwmonError::NoResponse => FsError::NoDeviceAddress, // ENXIO
        HwmonError::Timeout => FsError::TransferTimedOut, // ETIMEDOUT
        HwmonError::Busy => FsError::Busy,                // EBUSY
        HwmonError::Again => FsError::WouldBlock,         // EAGAIN
        HwmonError::Io => FsError::Io(narf_block::BlockError::IOError), // EIO
    }
}

/// Add the writable `pwm<n>` attribute paired with fan channel `n`.
///
/// Only called for channels the device marks controllable
/// ([`HwmonDevice::supports_fan_control`]), so the attribute always
/// has a real driver behind it. Show reads the live duty back via
/// [`HwmonDevice::read_pwm`] (empty when unreadable, per the
/// failed-read rule); store parses a decimal duty in 0–255 and
/// drives it through [`HwmonDevice::set_fan`].
///
/// Store errors: malformed or out-of-range input is
/// `FsError::InvalidData` (Linux `pwm_store` returns `-EINVAL`); a
/// driver refusal is `FsError::NoDevice`.
///
/// Linux ref: `hwmon_pwm_show` / `hwmon_pwm_store`
/// (drivers/hwmon/hwmon.c:282).
fn add_pwm_attr(
    kobj: &narf_filesystem::sysfs::Kobject,
    dev: Arc<dyn HwmonDevice + Send + Sync>,
    label: &str,
    n: u32,
) {
    let label_owned: &'static str = intern(String::from(label));
    let attr_name = intern(format!("pwm{}", n));
    let dev_show = dev.clone();
    kobject_add_writable_attr(
        kobj,
        attr_name,
        move || match dev_show.read_pwm(label_owned) {
            Some(duty) => format!("{}\n", duty),
            None => String::new(),
        },
        move |buf| {
            let s = core::str::from_utf8(buf)
                .map_err(|_| FsError::InvalidData)?
                .trim();
            let v: u32 = s.parse().map_err(|_| FsError::InvalidData)?;
            if v > 255 {
                return Err(FsError::InvalidData);
            }
            if dev.set_fan(label_owned, v as u8) {
                Ok(())
            } else {
                Err(FsError::NoDevice)
            }
        },
    );
}

/// Add `fan<n>_input` and `fan<n>_label` to `kobj`.
///
/// Linux ref: `hwmon_fan_input` (drivers/hwmon/hwmon.c:246).
fn add_fan_attrs(
    kobj: &narf_filesystem::sysfs::Kobject,
    dev: Arc<dyn HwmonDevice + Send + Sync>,
    label: &str,
    n: u32,
) {
    let label_owned: &'static str = intern(String::from(label));

    // fan<n>_input
    {
        let attr_name = intern(format!("fan{}_input", n));
        let dev2 = dev.clone();
        kobject_add_attr(kobj, attr_name, move || match dev2.read_fan(label_owned) {
            Some(rpm) => format!("{}\n", rpm),
            // Failed read: render empty, never a fabricated 0
            // (see the module docs, "Failed reads").
            None => String::new(),
        });
    }

    // fan<n>_label
    {
        let attr_name = intern(format!("fan{}_label", n));
        kobject_add_attr(kobj, attr_name, move || format!("{}\n", label_owned));
    }
}

/// Add `in<n>_input` and `in<n>_label` to `kobj`.
///
/// Linux ref: `hwmon_in_input` (drivers/hwmon/hwmon.c:218).
fn add_voltage_attrs(
    kobj: &narf_filesystem::sysfs::Kobject,
    dev: Arc<dyn HwmonDevice + Send + Sync>,
    label: &str,
    n: u32,
) {
    let label_owned: &'static str = intern(String::from(label));

    // in<n>_input
    {
        let attr_name = intern(format!("in{}_input", n));
        let dev2 = dev.clone();
        kobject_add_attr(kobj, attr_name, move || {
            match dev2.read_voltage(label_owned) {
                Some(mv) => format!("{}\n", mv),
                // Failed read: render empty, never a fabricated 0
                // (see the module docs, "Failed reads").
                None => String::new(),
            }
        });
    }

    // in<n>_label
    {
        let attr_name = intern(format!("in{}_label", n));
        kobject_add_attr(kobj, attr_name, move || format!("{}\n", label_owned));
    }
}

/// Add `curr<n>_input` and `curr<n>_label` to `kobj`.
///
/// Linux ref: `hwmon_curr_input` (drivers/hwmon/hwmon.c); the value
/// is milliamps (`Documentation/hwmon/sysfs-interface.rst`).
fn add_current_attrs(
    kobj: &narf_filesystem::sysfs::Kobject,
    dev: Arc<dyn HwmonDevice + Send + Sync>,
    label: &str,
    n: u32,
) {
    let label_owned: &'static str = intern(String::from(label));
    {
        let attr_name = intern(format!("curr{}_input", n));
        let dev2 = dev.clone();
        kobject_add_attr(kobj, attr_name, move || {
            match dev2.read_current(label_owned) {
                Some(ma) => format!("{}\n", ma),
                None => String::new(),
            }
        });
    }
    {
        let attr_name = intern(format!("curr{}_label", n));
        kobject_add_attr(kobj, attr_name, move || format!("{}\n", label_owned));
    }
}

/// Add `power<n>_input` and `power<n>_label` to `kobj`.
///
/// Linux ref: `hwmon_power_input` (drivers/hwmon/hwmon.c); the value
/// is microwatts (`Documentation/hwmon/sysfs-interface.rst`).
fn add_power_attrs(
    kobj: &narf_filesystem::sysfs::Kobject,
    dev: Arc<dyn HwmonDevice + Send + Sync>,
    label: &str,
    n: u32,
) {
    let label_owned: &'static str = intern(String::from(label));
    {
        let attr_name = intern(format!("power{}_input", n));
        let dev2 = dev.clone();
        kobject_add_attr(kobj, attr_name, move || {
            match dev2.read_power(label_owned) {
                Some(uw) => format!("{}\n", uw),
                None => String::new(),
            }
        });
    }
    {
        let attr_name = intern(format!("power{}_label", n));
        kobject_add_attr(kobj, attr_name, move || format!("{}\n", label_owned));
    }
}

/// Add `humidity<n>_input` and `humidity<n>_label` to `kobj`.
///
/// Linux ref: `hwmon_humidity_input` (drivers/hwmon/hwmon.c); the
/// value is milli-percent RH
/// (`Documentation/hwmon/sysfs-interface.rst`).
fn add_humidity_attrs(
    kobj: &narf_filesystem::sysfs::Kobject,
    dev: Arc<dyn HwmonDevice + Send + Sync>,
    label: &str,
    n: u32,
) {
    let label_owned: &'static str = intern(String::from(label));
    {
        let attr_name = intern(format!("humidity{}_input", n));
        let dev2 = dev.clone();
        kobject_add_attr(kobj, attr_name, move || {
            match dev2.read_humidity(label_owned) {
                Some(mp) => format!("{}\n", mp),
                None => String::new(),
            }
        });
    }
    {
        let attr_name = intern(format!("humidity{}_label", n));
        kobject_add_attr(kobj, attr_name, move || format!("{}\n", label_owned));
    }
}
