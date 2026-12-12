// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
//! SBS per-pack power_supply attributes. Register meanings follow the SBS
//! Smart Battery Data Specification 1.1. Names, signedness, units and serial
//! formatting follow the [Linux SBS battery driver, NVIDIA Corporation (2010)](
//! https://github.com/torvalds/linux/blob/03b7d7c0643bfc79f56f3b94ba170b808d483b79/drivers/power/supply/sbs-battery.c),
//! particularly sbs_data, sbs_unit_adjustment and sbs_get_battery_serial_number.
//! As Linux's sbs_get_battery_capacity does, the `charge_*` and `energy_*`
//! properties read the same capacity registers with `CAPACITY_MODE` forced
//! to mA / mAh or 10 mW / 10 mWh for the read, so both unit families are
//! exposed whatever mode the pack's firmware chose.

use super::*;
use alloc::format;
use core::fmt::Write;
use narf_filesystem::sysfs::{
    acpi_bus, class_glue, kobject_add_attr, kobject_add_fallible_attr, kobject_add_uevent_attr,
};

#[derive(Clone, Copy)]
enum Unit {
    Temperature,
    Minutes,
    SignedMilli,
    UnsignedMilli,
    PercentageError,
    /// Capacity register read in mAh mode, reported in µAh.
    Charge,
    /// Capacity register read in 10 mWh mode, reported in µWh.
    Energy,
}

use Unit::*;

const LIVE: &[(&str, u8, Unit)] = &[
    ("temp", CMD_TEMPERATURE, Temperature),
    ("time_to_empty_now", CMD_RUN_TIME_TO_EMPTY, Minutes),
    ("time_to_empty_avg", CMD_AVERAGE_TIME_TO_EMPTY, Minutes),
    ("time_to_full_avg", CMD_AVERAGE_TIME_TO_FULL, Minutes),
    ("current_avg", CMD_AVERAGE_CURRENT, SignedMilli),
    ("capacity_error_margin", CMD_MAX_ERROR, PercentageError),
    (
        "constant_charge_current_max",
        CMD_CHARGING_CURRENT,
        UnsignedMilli,
    ),
    (
        "constant_charge_voltage_max",
        CMD_CHARGING_VOLTAGE,
        UnsignedMilli,
    ),
    ("charge_now", CMD_REMAINING_CAPACITY, Charge),
    ("charge_full", CMD_FULL_CHARGE_CAPACITY, Charge),
    ("charge_full_design", CMD_DESIGN_CAPACITY, Charge),
    ("energy_now", CMD_REMAINING_CAPACITY, Energy),
    ("energy_full", CMD_FULL_CHARGE_CAPACITY, Energy),
    ("energy_full_design", CMD_DESIGN_CAPACITY, Energy),
];

impl Unit {
    fn convert(self, raw: u16) -> i32 {
        let n = i32::from(raw);
        match self {
            Temperature => n - 2731,
            Minutes => n * 60,
            SignedMilli => i32::from(raw as i16) * 1000,
            UnsignedMilli => n * 1000,
            // Linux's out-of-range fallback for a successfully read MaxError
            // word. Transport failures are returned separately, never as zero.
            PercentageError => {
                if raw <= 100 {
                    n
                } else {
                    0
                }
            }
            Charge => n * 1000,
            Energy => n * 10_000,
        }
    }

    /// The `BatteryMode.CAPACITY_MODE` family the register is read in:
    /// `Some(true)` for 10 mW / 10 mWh, `Some(false)` for mA / mAh, `None`
    /// for registers the mode does not affect.
    fn capacity_mode(self) -> Option<bool> {
        match self {
            Charge => Some(false),
            Energy => Some(true),
            _ => None,
        }
    }
}

fn read(slot: u8, command: u8, unit: Unit) -> Result<u16, SbsError> {
    // Keep selection, identity verification and the read in the same critical
    // section as other SBS consumers: every slot shares address 0x0b.
    let guard = SUBSYSTEM.lock();
    let bat = guard
        .as_ref()
        .and_then(|sub| sub.batteries().iter().find(|b| b.slot() == slot))
        .ok_or(SbsError::NotPresent)?;
    bat.select_and_verify()?;
    // The subsystem lock also serialises the mode switch, as Linux's
    // mode_lock does, so no other read sees the forced mode.
    match unit.capacity_mode() {
        Some(watts) => read_capacity_word(&*bat.transport, command, watts),
        None => bat.transport.read_word(ADDR_BATTERY, command),
    }
}

pub(super) fn publish(path: &str, name: &'static str, slot: u8, info: &SbsInfo) {
    let node = match acpi_bus::acpi_device_kobj(path) {
        Some(parent) => class_glue::class_device_with_parent(&parent, "power_supply", name),
        None => class_glue::class_device_virtual("power_supply", name),
    };
    if let Some(node) = node {
        attach(
            &node,
            name,
            info.manufacture_date,
            info.serial_number,
            move |cmd, unit| read(slot, cmd, unit),
        );
    }
}

fn attach(
    node: &Arc<narf_filesystem::sysfs::Kobject>,
    name: &'static str,
    date: ManufactureDate,
    serial: u16,
    read_word: impl Fn(u8, Unit) -> Result<u16, SbsError> + Copy + Send + Sync + 'static,
) {
    kobject_add_attr(node, "type", || String::from("Battery\n"));
    kobject_add_attr(node, "serial_number", move || format!("{serial:04x}\n"));
    for (attr, value) in [
        ("manufacture_year", date.year),
        ("manufacture_month", u16::from(date.month)),
        ("manufacture_day", u16::from(date.day)),
    ] {
        kobject_add_attr(node, attr, move || format!("{value}\n"));
    }
    for &(attr, cmd, unit) in LIVE {
        kobject_add_fallible_attr(node, attr, move || {
            read_word(cmd, unit)
                .map(|raw| format!("{}\n", unit.convert(raw)))
                .map_err(|_| narf_power::power_supply_ext::eio())
        });
    }
    kobject_add_uevent_attr(node, String::new());
    kobject_add_attr(node, "uevent", move || {
        let mut env = format!(
            "POWER_SUPPLY_NAME={name}\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_SERIAL_NUMBER={serial:04x}\nPOWER_SUPPLY_MANUFACTURE_YEAR={}\nPOWER_SUPPLY_MANUFACTURE_MONTH={}\nPOWER_SUPPLY_MANUFACTURE_DAY={}\n",
            date.year, date.month, date.day
        );
        for &(attr, cmd, unit) in LIVE {
            if let Ok(raw) = read_word(cmd, unit) {
                let _ = writeln!(
                    env,
                    "POWER_SUPPLY_{}={}",
                    attr.to_ascii_uppercase(),
                    unit.convert(raw)
                );
            }
        }
        env
    });
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_pack_properties() -> TestResult {
        let node = narf_filesystem::sysfs::Kobject::new_root("test-sbs-pack");
        attach(
            &node,
            "SBS1",
            ManufactureDate {
                year: 2024,
                month: 6,
                day: 15,
            },
            0xaf,
            |cmd, unit| {
                Ok(match (cmd, unit.capacity_mode()) {
                    // The same registers answer per the forced unit family.
                    (CMD_REMAINING_CAPACITY, Some(false)) => 3068,
                    (CMD_FULL_CHARGE_CAPACITY, Some(false)) => 4870,
                    (CMD_DESIGN_CAPACITY, Some(false)) => 5200,
                    (CMD_REMAINING_CAPACITY, Some(true)) => 3700,
                    (CMD_FULL_CHARGE_CAPACITY, Some(true)) => 5900,
                    (CMD_DESIGN_CAPACITY, Some(true)) => 6300,
                    (CMD_TEMPERATURE, None) => 2981,
                    (CMD_RUN_TIME_TO_EMPTY, None) => 120,
                    (CMD_AVERAGE_TIME_TO_EMPTY, None) => u16::MAX,
                    (CMD_AVERAGE_CURRENT, None) => (-1500_i16) as u16,
                    (CMD_MAX_ERROR, None) => 5,
                    (CMD_CHARGING_CURRENT, None) => 2500,
                    (CMD_CHARGING_VOLTAGE, None) => 12600,
                    _ => return Err(SbsError::NotPresent),
                })
            },
        );
        for (attr, expected) in [
            ("type", "Battery\n"),
            ("serial_number", "00af\n"),
            ("manufacture_year", "2024\n"),
            ("manufacture_month", "6\n"),
            ("manufacture_day", "15\n"),
            ("temp", "250\n"),
            ("time_to_empty_now", "7200\n"),
            ("time_to_empty_avg", "3932100\n"),
            ("current_avg", "-1500000\n"),
            ("capacity_error_margin", "5\n"),
            ("constant_charge_current_max", "2500000\n"),
            ("constant_charge_voltage_max", "12600000\n"),
            ("charge_now", "3068000\n"),
            ("charge_full", "4870000\n"),
            ("charge_full_design", "5200000\n"),
            ("energy_now", "37000000\n"),
            ("energy_full", "59000000\n"),
            ("energy_full_design", "63000000\n"),
        ] {
            if node.attr_show_result(attr).as_deref() != Ok(expected) {
                return TestResult::Fail("SBS pack property, register or unit mismatch");
            }
        }
        let env = node.attr_show_result("uevent").unwrap_or_default();
        if node.attr_show_result("time_to_full_avg") != Err(narf_power::power_supply_ext::eio())
            || env.contains("TIME_TO_FULL_AVG")
            || !env.contains("POWER_SUPPLY_CURRENT_AVG=-1500000\n")
            || !env.contains("POWER_SUPPLY_CHARGE_NOW=3068000\n")
            || !env.contains("POWER_SUPPLY_ENERGY_NOW=37000000\n")
        {
            return TestResult::Fail(
                "unsupported register must not suppress or fabricate telemetry",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_pack_properties);
}
