// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux `hwmon_notify_event` (`drivers/hwmon/hwmon.c`): a driver reports
//! that an attribute of one of its channels changed (an alarm fired, a limit
//! was crossed). The core names the attribute from Linux's per-type
//! templates (`__templates`, numbered from `hwmon_attr_base`), wakes its
//! pollers (`sysfs_notify`), sends a KOBJ_CHANGE uevent carrying
//! `NAME=<attribute>` (`kobject_uevent_env`) and, for a temperature, updates
//! the channel's Devicetree thermal zone (`hwmon_thermal_notify`).

use alloc::format;
use alloc::string::String;

use narf_filesystem::uevent::UeventAction;

use crate::registry::HwmonId;

/// Linux `enum hwmon_sensor_types`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum HwmonSensorType {
    Chip = 0,
    Temp = 1,
    In = 2,
    Curr = 3,
    Power = 4,
    Energy = 5,
    Energy64 = 6,
    Humidity = 7,
    Fan = 8,
    Pwm = 9,
    Intrusion = 10,
}

/// `hwmon_chip_attrs` (no channel number).
const CHIP: &[&str] = &[
    "temp_reset_history",
    "in_reset_history",
    "curr_reset_history",
    "power_reset_history",
    "update_interval",
    "update_interval_us",
    "alarms",
    "samples",
    "curr_samples",
    "in_samples",
    "power_samples",
    "temp_samples",
    "beep_enable",
];
/// `hwmon_temp_attr_templates` (`temp%d_<suffix>`), in `hwmon_temp_*` order.
const TEMP: &[&str] = &[
    "enable",
    "input",
    "type",
    "lcrit",
    "lcrit_hyst",
    "min",
    "min_hyst",
    "max",
    "max_hyst",
    "crit",
    "crit_hyst",
    "emergency",
    "emergency_hyst",
    "alarm",
    "lcrit_alarm",
    "min_alarm",
    "max_alarm",
    "crit_alarm",
    "emergency_alarm",
    "fault",
    "offset",
    "label",
    "lowest",
    "highest",
    "reset_history",
    "rated_min",
    "rated_max",
    "beep",
];
/// `hwmon_in_attr_templates`.
const IN: &[&str] = &[
    "enable",
    "input",
    "min",
    "max",
    "lcrit",
    "crit",
    "lemergency",
    "emergency",
    "average",
    "lowest",
    "highest",
    "reset_history",
    "label",
    "alarm",
    "min_alarm",
    "max_alarm",
    "lcrit_alarm",
    "crit_alarm",
    "lemergency_alarm",
    "emergency_alarm",
    "rated_min",
    "rated_max",
    "beep",
    "fault",
];
/// `hwmon_curr_attr_templates`.
const CURR: &[&str] = &[
    "enable",
    "input",
    "min",
    "max",
    "lcrit",
    "crit",
    "emergency",
    "average",
    "lowest",
    "highest",
    "reset_history",
    "label",
    "alarm",
    "min_alarm",
    "max_alarm",
    "lcrit_alarm",
    "crit_alarm",
    "emergency_alarm",
    "rated_min",
    "rated_max",
    "beep",
];
/// `hwmon_power_attr_templates`.
const POWER: &[&str] = &[
    "enable",
    "average",
    "average_interval",
    "average_interval_max",
    "average_interval_min",
    "average_highest",
    "average_lowest",
    "average_max",
    "average_min",
    "input",
    "input_highest",
    "input_lowest",
    "reset_history",
    "accuracy",
    "cap",
    "cap_hyst",
    "cap_max",
    "cap_min",
    "min",
    "max",
    "lcrit",
    "crit",
    "label",
    "alarm",
    "cap_alarm",
    "min_alarm",
    "max_alarm",
    "lcrit_alarm",
    "crit_alarm",
    "rated_min",
    "rated_max",
];
/// `hwmon_energy_attr_templates` (also `hwmon_energy64`).
const ENERGY: &[&str] = &["enable", "input", "label"];
/// `hwmon_humidity_attr_templates`.
const HUMIDITY: &[&str] = &[
    "enable",
    "input",
    "label",
    "min",
    "min_hyst",
    "max",
    "max_hyst",
    "alarm",
    "fault",
    "rated_min",
    "rated_max",
    "min_alarm",
    "max_alarm",
];
/// `hwmon_fan_attr_templates`.
const FAN: &[&str] = &[
    "enable",
    "input",
    "label",
    "min",
    "max",
    "div",
    "pulses",
    "target",
    "alarm",
    "min_alarm",
    "max_alarm",
    "fault",
    "beep",
];
/// `hwmon_pwm_attr_templates` (`hwmon_pwm_input` is the bare `pwm%d`).
const PWM: &[&str] = &["", "enable", "mode", "freq", "auto_channels_temp"];
/// `hwmon_intrusion_attr_templates`.
const INTRUSION: &[&str] = &["alarm", "beep"];

/// `MAX_SYSFS_ATTR_NAME_LENGTH`: the `scnprintf` buffer of an attribute name.
const MAX_SYSFS_ATTR_NAME_LENGTH: usize = 32;

/// Linux `hwmon_attr_base`: `in` and `intrusion` channels are numbered from
/// 0, every other type from 1.
pub const fn hwmon_attr_base(kind: HwmonSensorType) -> u32 {
    match kind {
        HwmonSensorType::In | HwmonSensorType::Intrusion => 0,
        _ => 1,
    }
}

/// The sysfs name of attribute `attr` (the type's `hwmon_*_<attr>` index)
/// of channel `channel`: `__templates[type][attr]` formatted with
/// `hwmon_attr_base(type) + channel`. `None` for an attribute past the
/// type's table (`__templates_size`).
pub fn hwmon_attr_name(kind: HwmonSensorType, attr: u32, channel: u32) -> Option<String> {
    let (prefix, table) = match kind {
        HwmonSensorType::Chip => ("", CHIP),
        HwmonSensorType::Temp => ("temp", TEMP),
        HwmonSensorType::In => ("in", IN),
        HwmonSensorType::Curr => ("curr", CURR),
        HwmonSensorType::Power => ("power", POWER),
        HwmonSensorType::Energy | HwmonSensorType::Energy64 => ("energy", ENERGY),
        HwmonSensorType::Humidity => ("humidity", HUMIDITY),
        HwmonSensorType::Fan => ("fan", FAN),
        HwmonSensorType::Pwm => ("pwm", PWM),
        HwmonSensorType::Intrusion => ("intrusion", INTRUSION),
    };
    let suffix = table.get(attr as usize)?;
    let mut name = if kind == HwmonSensorType::Chip {
        String::from(*suffix)
    } else {
        let n = hwmon_attr_base(kind) + channel;
        if suffix.is_empty() {
            format!("{prefix}{n}")
        } else {
            format!("{prefix}{n}_{suffix}")
        }
    };
    // `scnprintf` into `char sattr[MAX_SYSFS_ATTR_NAME_LENGTH]`.
    name.truncate(MAX_SYSFS_ATTR_NAME_LENGTH - 1);
    Some(name)
}

/// Linux `hwmon_notify_event(dev, type, attr, channel)`: `-EINVAL` (22) for
/// an id that is not a registered hwmon device (`is_hwmon_device`) or an
/// attribute past the type's templates; else `sysfs_notify` on the
/// attribute, a KOBJ_CHANGE uevent with `NAME=<attribute>` on
/// `hwmon<id>` (once the sysfs bridge has published it) and, for
/// [`HwmonSensorType::Temp`], `hwmon_thermal_notify` for the channel (its
/// Devicetree thermal zone is read again).
pub fn hwmon_notify_event(
    id: HwmonId,
    kind: HwmonSensorType,
    attr: u32,
    channel: u32,
) -> Result<(), i32> {
    if crate::registry::device(id).is_none() {
        return Err(22);
    }
    let sattr = hwmon_attr_name(kind, attr, channel).ok_or(22)?;
    if let Some(kobj) = crate::sysfs_bridge::device_kobject(id) {
        narf_filesystem::sysfs::kobject_notify(&kobj, &sattr);
        narf_filesystem::sysfs::kobject_emit_uevent_env(
            &kobj,
            UeventAction::Change,
            &[("NAME", sattr.as_str())],
        );
    }
    if kind == HwmonSensorType::Temp {
        crate::thermal_of::hwmon_thermal_notify(id, channel);
    }
    Ok(())
}
