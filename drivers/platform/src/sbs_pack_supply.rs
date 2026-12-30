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
//! `present` and `health` follow sbs_get_battery_presence_and_health and, for
//! TI bq20z65/bq20z75 gauges, sbs_get_ti_battery_presence_and_health.

use super::*;
use alloc::format;
use core::fmt::Write;
use narf_filesystem::sysfs::{
    acpi_bus, class_glue, kobject_add_attr, kobject_add_fallible_attr, kobject_add_uevent_attr,
};
use narf_lib::tcb_arena::TcbArc;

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

/// Linux `POWER_SUPPLY_HEALTH_*` values an SBS pack reports, rendered as the
/// power_supply class's `POWER_SUPPLY_HEALTH_TEXT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    Unknown,
    Good,
    Overheat,
    Dead,
    UnspecifiedFailure,
    CalibrationRequired,
}

impl Health {
    fn text(self) -> &'static str {
        match self {
            Health::Unknown => "Unknown",
            Health::Good => "Good",
            Health::Overheat => "Overheat",
            Health::Dead => "Dead",
            Health::UnspecifiedFailure => "Unspecified failure",
            Health::CalibrationRequired => "Calibration required",
        }
    }
}

/// TI bq20z65/bq20z75 `ManufacturerAccess()` subcommand; the next read of the
/// same register returns the gauge's operation status (Linux
/// `MANUFACTURER_ACCESS_STATUS`).
const MANUFACTURER_ACCESS_STATUS: u16 = 0x0006;
/// Bits 8–11 of that status, as Linux decodes them.
const TI_STATE_UNSPECIFIED_FAILURE: u16 = 0x09;
const TI_STATE_OVERHEAT: u16 = 0x0B;
const TI_STATE_DEAD: u16 = 0x0C;
const TI_STATE_REMOVED: u16 = 0x0F;

/// Linux enables its TI path (`SBS_FLAGS_TI_BQ20ZX5`) from the `bq20z65` /
/// `bq20z75` device id. An `ACPI0002` subsystem carries no such id, so the
/// gauge is recognised by the `DeviceName()` it reports.
fn is_ti_bq20zx5(device_name: &str) -> bool {
    let name = device_name.trim();
    ["bq20z65", "bq20z75"]
        .iter()
        .any(|id| name.eq_ignore_ascii_case(id))
}

/// Linux `sbs_bat_needs_calibration`: a failed BatteryMode read is "no".
fn needs_calibration<T: SbsTransport>(t: &T) -> bool {
    t.read_word(ADDR_BATTERY, CMD_BATTERY_MODE)
        .is_ok_and(|mode| mode & battery_mode::CONDITION_FLAG != 0)
}

/// `(present, health)` of the pack at 0x0b. `Err` when the pack does not
/// answer: `present` then reads 0 and `health` has no value, as in Linux.
fn presence_and_health<T: SbsTransport>(t: &T, ti: bool) -> Result<(bool, Health), SbsError> {
    if !ti {
        // SBS has no general health command; a BatteryStatus answer is
        // presence, and only the calibration request is known.
        t.read_word(ADDR_BATTERY, CMD_BATTERY_STATUS)?;
        let health = if needs_calibration(t) {
            Health::CalibrationRequired
        } else {
            Health::Unknown
        };
        return Ok((true, health));
    }
    t.write_word(
        ADDR_BATTERY,
        CMD_MANUFACTURER_ACCESS,
        MANUFACTURER_ACCESS_STATUS,
    )?;
    let state = (t.read_word(ADDR_BATTERY, CMD_MANUFACTURER_ACCESS)? & 0x0F00) >> 8;
    let health = match state {
        TI_STATE_UNSPECIFIED_FAILURE => Health::UnspecifiedFailure,
        TI_STATE_OVERHEAT => Health::Overheat,
        TI_STATE_DEAD => Health::Dead,
        _ if needs_calibration(t) => Health::CalibrationRequired,
        _ => Health::Good,
    };
    Ok((state != TI_STATE_REMOVED, health))
}

/// Run `f` against the pack in `slot`. Keep selection, identity verification
/// and the transaction in the same critical section as other SBS consumers:
/// every slot shares address 0x0b.
fn with_pack<R>(
    slot: u8,
    f: impl FnOnce(&IchSmbusTransport) -> Result<R, SbsError>,
) -> Result<R, SbsError> {
    let guard = SUBSYSTEM.lock();
    let bat = guard
        .as_ref()
        .and_then(|sub| sub.batteries().iter().find(|b| b.slot() == slot))
        .ok_or(SbsError::NotPresent)?;
    bat.select_and_verify()?;
    f(&bat.transport)
}

fn read(slot: u8, command: u8, unit: Unit) -> Result<u16, SbsError> {
    // The subsystem lock also serialises the mode switch, as Linux's
    // mode_lock does, so no other read sees the forced mode.
    with_pack(slot, |t| match unit.capacity_mode() {
        Some(watts) => read_capacity_word(t, command, watts),
        None => t.read_word(ADDR_BATTERY, command),
    })
}

pub(super) fn publish(path: &str, name: &'static str, slot: u8, info: &SbsInfo) {
    let node = match acpi_bus::acpi_device_kobj(path) {
        Some(parent) => class_glue::class_device_with_parent(&parent, "power_supply", name),
        None => class_glue::class_device_virtual("power_supply", name),
    };
    if let Some(node) = node {
        let ti = is_ti_bq20zx5(&info.device_name);
        attach(
            &node,
            name,
            info.manufacture_date,
            info.serial_number,
            move |cmd, unit| read(slot, cmd, unit),
            move || with_pack(slot, |t| presence_and_health(t, ti)),
        );
    }
}

fn attach(
    node: &TcbArc<narf_filesystem::sysfs::Kobject>,
    name: &'static str,
    date: ManufactureDate,
    serial: u16,
    read_word: impl Fn(u8, Unit) -> Result<u16, SbsError> + Copy + Send + Sync + 'static,
    condition: impl Fn() -> Result<(bool, Health), SbsError> + Copy + Send + Sync + 'static,
) {
    kobject_add_attr(node, "type", || String::from("Battery\n"));
    kobject_add_fallible_attr(node, "health", move || {
        condition()
            .map(|(_, health)| format!("{}\n", health.text()))
            .map_err(|_| narf_power::power_supply_ext::eio())
    });
    kobject_add_attr(node, "present", move || {
        format!("{}\n", u8::from(matches!(condition(), Ok((true, _)))))
    });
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
        let state = condition();
        if let Ok((_, health)) = &state {
            let _ = writeln!(env, "POWER_SUPPLY_HEALTH={}", health.text());
        }
        let _ = writeln!(
            env,
            "POWER_SUPPLY_PRESENT={}",
            u8::from(matches!(state, Ok((true, _))))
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
            || Ok((true, Health::CalibrationRequired)),
        );
        for (attr, expected) in [
            ("type", "Battery\n"),
            ("health", "Calibration required\n"),
            ("present", "1\n"),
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
            || !env.contains("POWER_SUPPLY_HEALTH=Calibration required\n")
            || !env.contains("POWER_SUPPLY_PRESENT=1\n")
        {
            return TestResult::Fail(
                "unsupported register must not suppress or fabricate telemetry",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_pack_properties);

    fn smoke_pack_absent_has_no_health() -> TestResult {
        let node = narf_filesystem::sysfs::Kobject::new_root("test-sbs-pack-absent");
        attach(
            &node,
            "SBS0",
            ManufactureDate {
                year: 2024,
                month: 6,
                day: 15,
            },
            0xaf,
            |_, _| Err(SbsError::NotPresent),
            || Err(SbsError::NotPresent),
        );
        let env = node.attr_show_result("uevent").unwrap_or_default();
        if node.attr_show_result("present").as_deref() != Ok("0\n")
            || node.attr_show_result("health") != Err(narf_power::power_supply_ext::eio())
            || env.contains("POWER_SUPPLY_HEALTH=")
            || !env.contains("POWER_SUPPLY_PRESENT=0\n")
        {
            return TestResult::Fail("a silent pack must read absent with no health value");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_pack_absent_has_no_health);

    /// A pack at 0x0b: `mode` is its BatteryMode word (`None`: the pack does
    /// not answer); `ti_status` is a TI gauge's ManufacturerAccess status
    /// reply, served only after the status subcommand was written.
    #[derive(Debug)]
    struct FakePack {
        mode: Option<u16>,
        ti_status: Option<u16>,
        written: core::cell::Cell<Option<(u8, u16)>>,
    }

    impl FakePack {
        fn new(mode: Option<u16>, ti_status: Option<u16>) -> Self {
            Self {
                mode,
                ti_status,
                written: core::cell::Cell::new(None),
            }
        }
    }

    impl SbsTransport for FakePack {
        fn read_word(&self, addr: u8, cmd: u8) -> Result<u16, SbsError> {
            let mode = self.mode.ok_or(SbsError::NotPresent)?;
            match (addr, cmd) {
                (ADDR_BATTERY, CMD_BATTERY_STATUS) => Ok(0x00C0),
                (ADDR_BATTERY, CMD_BATTERY_MODE) => Ok(mode),
                (ADDR_BATTERY, CMD_MANUFACTURER_ACCESS)
                    if self.written.get()
                        == Some((CMD_MANUFACTURER_ACCESS, MANUFACTURER_ACCESS_STATUS)) =>
                {
                    self.ti_status.ok_or(SbsError::NotPresent)
                }
                _ => Err(SbsError::NotPresent),
            }
        }

        fn write_word(&self, addr: u8, cmd: u8, value: u16) -> Result<(), SbsError> {
            if addr != ADDR_BATTERY || self.mode.is_none() {
                return Err(SbsError::NotPresent);
            }
            self.written.set(Some((cmd, value)));
            Ok(())
        }

        fn read_block(&self, _addr: u8, _cmd: u8) -> Result<Vec<u8>, SbsError> {
            Err(SbsError::NotPresent)
        }
    }

    fn smoke_pack_presence_and_health() -> TestResult {
        // Linux sbs_get_battery_presence_and_health: BatteryMode bit 7 is
        // the only health an ordinary SBS pack reports (#2748).
        let calibrate = battery_mode::CONDITION_FLAG | battery_mode::CAPACITY_MODE;
        for (mode, expected) in [
            (calibrate, Ok((true, Health::CalibrationRequired))),
            (battery_mode::CAPACITY_MODE, Ok((true, Health::Unknown))),
        ] {
            let pack = FakePack::new(Some(mode), None);
            if presence_and_health(&pack, false) != expected || pack.written.get().is_some() {
                return TestResult::Fail("SBS health must come from BatteryMode bit 7 alone");
            }
        }
        if presence_and_health(&FakePack::new(None, None), false).is_ok() {
            return TestResult::Fail("a pack that does not answer must have no health");
        }
        // Linux sbs_get_ti_battery_presence_and_health: bits 8-11 of the
        // ManufacturerAccess status after subcommand 0x0006.
        for (mode, status, expected) in [
            (0, 0x0900, (true, Health::UnspecifiedFailure)),
            (calibrate, 0x3B5A, (true, Health::Overheat)),
            (0, 0x0C00, (true, Health::Dead)),
            (0, 0x0F00, (false, Health::Good)),
            (calibrate, 0x0000, (true, Health::CalibrationRequired)),
            (0, 0x0000, (true, Health::Good)),
        ] {
            let pack = FakePack::new(Some(mode), Some(status));
            if presence_and_health(&pack, true) != Ok(expected) {
                return TestResult::Fail("TI ManufacturerAccess status decoded wrongly");
            }
            if pack.written.get() != Some((CMD_MANUFACTURER_ACCESS, MANUFACTURER_ACCESS_STATUS)) {
                return TestResult::Fail("TI path must write the status subcommand first");
            }
        }
        if presence_and_health(&FakePack::new(None, Some(0)), true).is_ok() {
            return TestResult::Fail("a TI gauge that does not answer must have no health");
        }
        for (name, ti) in [
            ("bq20z75", true),
            (" BQ20Z65", true),
            ("bq20z45", false),
            ("bq40z50", false),
            ("", false),
        ] {
            if is_ti_bq20zx5(name) != ti {
                return TestResult::Fail("TI bq20z65/75 recognised by the wrong DeviceName");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_pack_presence_and_health);
}
