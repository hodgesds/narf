// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! `/sys/class/power_supply/` and `/sys/class/thermal/` sysfs bridge.
//!
//! Wires NARF's typed ACPI battery, AC adapter, and thermal-zone
//! objects into Linux-compatible sysfs attribute trees so that
//! userspace tools (UPower, `cat /sys/class/power_supply/BAT0/status`,
//! lm_sensors...) see familiar files.
//!
//! # Linux references
//!
//! - `drivers/power/supply/power_supply_sysfs.c` — `POWER_SUPPLY_ATTR`
//!   macro expands to `lower_case(PROP_NAME)`, all read via
//!   `power_supply_show_property` (line 413 in 6.9 tree).  Status
//!   strings from `POWER_SUPPLY_STATUS_TEXT[]` (line 77), type strings
//!   from `POWER_SUPPLY_TYPE_TEXT[]` (line 47).
//! - `drivers/thermal/thermal_sysfs.c` — `temp_show` (line 36),
//!   `mode_show` (line 53), `trip_point_type_show` (line 95),
//!   `trip_point_temp_show` (line 140), `trip_point_hyst_show`
//!   (line 186), `policy_show` (line 212),
//!   `available_policies_show` (line 220), `max_state_show` (line 511),
//!   `cur_state_show` (line 519).
//!
//! # Scope
//!
//! - Battery/AC reads share a one-second firmware snapshot, invalidated by
//!   notifications. No lock spans AML evaluation. Attribute and uevent
//!   rendering uses the same snapshot and omits unavailable properties.
//! - For cooling devices the current level is stored in an
//!   `IrqSafeSpinLock<u64>` inside `CoolingDeviceNode`; its
//!   `cur_state_store`-equivalent is still modelled in the test
//!   harness only — the attr is registered read-only here, so a
//!   userspace write gets `ReadOnly`. (The VFS layer itself has
//!   dispatched writes to registered store fns since the sysfs
//!   store path landed in `narf_filesystem::sysfs`; this bridge's
//!   one production store today is `/sys/power/state`, below.)
//! - `mode` is always "enabled\n" (NARF has no runtime thermal-zone
//!   disable; modelling the flag is deferred).
//!
//! # Units (matching Linux exactly)
//!
//! - Energy: µWh (`energy_full`, `energy_full_design`, `energy_now`)
//! - Voltage: µV (`voltage_now`)
//! - Charge/current: µAh/µA for `power_unit == 1`, unsigned magnitudes.
//! - Energy/power: µWh/µW for `power_unit == 0`.
//! - Alarm: µWh (`alarm`, writable); the `_BTP` trip point in raw
//!   capacity units, defaulting to `design_capacity_warning`. A battery
//!   notify that finds the battery critical or at its alarm reports a
//!   wakeup event on the battery's ACPI device, as Linux's
//!   `acpi_battery_update` does.
//! - Unknown ACPI values are device errors, never fabricated readings.
//! - Temperature: milli-degrees C (`temp`, `trip_point_<i>_temp`)
//! - Capacity: percentage 0..100 (`capacity`)
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/battery.c::acpi_battery_get_property and
//! drivers/power/supply/power_supply_sysfs.c::{power_supply_format_property,
//! power_supply_uevent} for units, unknown properties and uevent content;
//! power_supply_core.c::power_supply_changed_work for deferred events.
//! The one-second shared snapshot/cache is independently implemented NARF policy.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbString;

use narf_filesystem::sysfs::{
    class_device_register, class_register, get_or_create_child, get_root, kobject_add_attr,
    kobject_add_writable_attr,
};

use crate::ac::AcAdapter;
use crate::acpi_thermal::{ThermalTripPoints, ThermalZone};
use crate::battery::{BatteryDevice, BatteryStateBits};
use narf_lib::tcb_arena::TcbArc;

// ── Cooling-device state store ────────────────────────────────────────
//
// Linux `cur_state_show/store` (thermal_sysfs.c:519/533) reads/writes a
// `u64` through `cdev->ops->{get,set}_cur_state`.  In NARF we model
// this as an `Arc<IrqSafeSpinLock<u64>>` shared between the sysfs
// bridge node and the test harness.

/// Internal writable state for one cooling device sysfs node.
#[derive(Clone, Debug)]
pub struct CoolingDeviceNode {
    /// Device type string ("Fan", "Processor", ...).  Linux ref:
    /// `cdev->type` used in `type_show` at thermal_sysfs.c.
    pub dev_type: &'static str,
    /// Highest supported level (0..=max_state).  Linux ref:
    /// `max_state_show` at thermal_sysfs.c:511.
    pub max_state: u64,
    /// Current active level.  Shared between the bridge (reads) and
    /// any driver / test that drives cooling levels.  Linux ref:
    /// `cur_state_show` at thermal_sysfs.c:519.
    pub cur_state: Arc<IrqSafeSpinLock<u64>>,
}

impl CoolingDeviceNode {
    /// Convenience constructor.
    pub fn new(dev_type: &'static str, max_state: u64) -> Self {
        Self {
            dev_type,
            max_state,
            cur_state: Arc::new(IrqSafeSpinLock::new(0)),
        }
    }
}

// ── power_supply class ────────────────────────────────────────────────

const BATTERY_UNKNOWN: u64 = 0xffff_ffff;
const SUPPLY_CACHE_NS: u64 = 1_000_000_000;
const BATTERY_COMMON: &[&str] = &[
    "type",
    "present",
    "status",
    "capacity",
    "capacity_level",
    "voltage_now",
    "voltage_min_design",
    "cycle_count",
    "model_name",
    "manufacturer",
    "serial_number",
    "technology",
];
const BATTERY_ENERGY: &[&str] = &[
    "energy_full",
    "energy_full_design",
    "energy_now",
    "power_now",
];
const BATTERY_CHARGE: &[&str] = &[
    "charge_full",
    "charge_full_design",
    "charge_now",
    "current_now",
];

/// Like Linux's battery state cache: one firmware transaction sequence is
/// shared by the attribute fan-out. No lock spans AML, EC I/O or allocation.
struct SupplyCache<T> {
    value: IrqSafeSpinLock<(u64, u64, Arc<T>)>,
    generation: core::sync::atomic::AtomicU64,
    refreshing: core::sync::atomic::AtomicBool,
}

impl<T> SupplyCache<T> {
    fn new(value: T) -> Self {
        Self {
            value: IrqSafeSpinLock::new((narf_time::monotonic_ns(), 0, Arc::new(value))),
            generation: core::sync::atomic::AtomicU64::new(0),
            refreshing: core::sync::atomic::AtomicBool::new(false),
        }
    }

    fn invalidate(&self) {
        self.generation
            .fetch_add(1, core::sync::atomic::Ordering::Release);
    }

    fn read(&self, refresh: impl FnOnce() -> T) -> Arc<T> {
        use core::sync::atomic::Ordering;
        let generation = self.generation.load(Ordering::Acquire);
        {
            let cached = self.value.lock();
            if cached.1 == generation
                && narf_time::monotonic_ns().saturating_sub(cached.0) < SUPPLY_CACHE_NS
            {
                return cached.2.clone();
            }
        }
        if self
            .refreshing
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Another reader owns the bounded refresh. Never spin behind EC I/O.
            return self.value.lock().2.clone();
        }
        struct Refresh<'a>(&'a core::sync::atomic::AtomicBool);
        impl Drop for Refresh<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _refresh = Refresh(&self.refreshing);
        // A reader may have refreshed between our first lookup and CAS.
        // Recheck after claiming ownership, as Linux does under its mutex.
        {
            let cached = self.value.lock();
            if cached.1 == generation
                && narf_time::monotonic_ns().saturating_sub(cached.0) < SUPPLY_CACHE_NS
            {
                return cached.2.clone();
            }
        }
        // The next reader may be in another protection domain.
        let value = narf_lib::sync::with_shared_alloc(|| Arc::new(refresh()));
        let displaced = {
            let mut cached = self.value.lock();
            core::mem::replace(
                &mut *cached,
                (narf_time::monotonic_ns(), generation, value.clone()),
            )
        };
        drop(displaced);
        value
    }
}

#[derive(Clone)]
struct BatteryReading {
    present: Result<bool, crate::battery::BatteryError>,
    info: Result<crate::battery::BatteryInfo, crate::battery::BatteryError>,
    status: Result<crate::battery::BatteryStatus, crate::battery::BatteryError>,
    system_supplied: bool,
    /// Current `_BTP` trip point in raw capacity units (`None` =
    /// no alarm armed). Supplied by the owning `BatterySupply`,
    /// not by the firmware read.
    alarm: Option<u64>,
}

fn battery_error(error: crate::battery::BatteryError) -> narf_filesystem::FsError {
    match error {
        crate::battery::BatteryError::MethodMissing | crate::battery::BatteryError::NotPresent => {
            narf_filesystem::FsError::NoDevice
        }
        _ => narf_filesystem::FsError::Io(narf_block::BlockError::IOError),
    }
}

fn known_battery_value(value: u64) -> Result<u64, narf_filesystem::FsError> {
    if value == BATTERY_UNKNOWN || value > u32::MAX as u64 {
        Err(narf_filesystem::FsError::NoDevice)
    } else {
        Ok(value)
    }
}

fn battery_capacity(
    info: &crate::battery::BatteryInfo,
    status: &crate::battery::BatteryStatus,
) -> Result<u64, narf_filesystem::FsError> {
    let full = [info.last_full_charge, info.design_capacity]
        .into_iter()
        .find(|value| *value != 0 && known_battery_value(*value).is_ok())
        .ok_or(narf_filesystem::FsError::NoDevice)?;
    let remaining = known_battery_value(status.remaining_capacity)?;
    Ok(((remaining * 100 + full / 2) / full).min(100))
}

impl BatteryReading {
    fn read(bat: &BatteryDevice, alarm: Option<u64>) -> Self {
        let present = bat.present();
        let (info, status) = if matches!(present, Ok(true)) {
            (bat.info(), bat.status())
        } else {
            (
                Err(crate::battery::BatteryError::NotPresent),
                Err(crate::battery::BatteryError::NotPresent),
            )
        };
        Self {
            present,
            info,
            status,
            system_supplied: crate::ac::present(),
            alarm,
        }
    }

    /// Keep the last good firmware state across a transient failure.
    /// Linux's `acpi_battery_update` returns the error and leaves the
    /// old `_BIX` / `_BST` state in place, and the property read serves
    /// it (drivers/acpi/battery.c), so an EC timeout never blanks the
    /// supply. Here a timed-out `_STA` keeps the whole previous reading
    /// and a timed-out info or status read keeps that part; a removed
    /// battery or a missing / broken method replaces it (#2745).
    fn keep_last_good(mut self, previous: &Self) -> Self {
        let transient = |error: &crate::battery::BatteryError| error.is_transient();
        if self.present.as_ref().err().is_some_and(transient) && previous.present.is_ok() {
            self.present = previous.present;
            self.info = previous.info.clone();
            self.status = previous.status;
            return self;
        }
        if self.info.as_ref().err().is_some_and(transient) && previous.info.is_ok() {
            self.info = previous.info.clone();
        }
        if self.status.as_ref().err().is_some_and(transient) && previous.status.is_ok() {
            self.status = previous.status;
        }
        self
    }

    /// This reading as the properties see it: the firmware info and
    /// state with the battery quirks applied
    /// ([`crate::battery_quirks::apply`]; Linux runs
    /// `acpi_battery_quirks` after every successful update, before any
    /// property or the wakeup test reads the values). The reading
    /// itself keeps the raw firmware values, so a part kept across a
    /// transient failure ([`Self::keep_last_good`]) is never adjusted
    /// twice, and the `_BTP` alarm default stays the raw warning
    /// capacity, as Linux's `acpi_battery_init_alarm` runs before the
    /// quirks. With either read failed nothing is adjusted: Linux's
    /// update returns before the quirks.
    fn quirked(&self) -> Self {
        let mut view = self.clone();
        if let (Ok(info), Ok(status)) = (view.info.as_mut(), view.status.as_mut()) {
            crate::battery_quirks::apply(
                info,
                status,
                crate::battery_quirks::BatteryQuirkPlatform::boot(),
            );
        }
        view
    }

    fn unit(&self) -> Option<u8> {
        self.info
            .as_ref()
            .ok()
            .and_then(|info| u8::try_from(info.power_unit).ok())
            .filter(|unit| *unit <= 1)
    }

    fn charged(&self) -> bool {
        let (Ok(info), Ok(status)) = (&self.info, &self.status) else {
            return false;
        };
        if known_battery_value(status.remaining_capacity).is_err() || status.remaining_capacity == 0
        {
            return false;
        }
        // Linux `acpi_battery_is_charged` (drivers/acpi/battery.c): any
        // non-zero state word (charging, discharging, critical, charge
        // limit) is not "charged". Charging/discharging/limit are
        // handled by earlier branches; critical-only must not read Full.
        if status.state.contains(BatteryStateBits::CRITICAL) {
            return false;
        }
        (known_battery_value(info.last_full_charge).is_ok()
            && info.last_full_charge == status.remaining_capacity)
            || (known_battery_value(info.design_capacity).is_ok()
                && info.design_capacity != 0
                && info.design_capacity <= status.remaining_capacity)
    }

    /// An alarm is present and `capacity_now <= alarm`: the
    /// `capacity_level` Low test and half of the wakeup test.
    fn at_alarm(&self, state: &crate::battery::BatteryStatus) -> bool {
        self.alarm.is_some_and(|alarm| {
            known_battery_value(state.remaining_capacity).is_ok()
                && state.remaining_capacity <= alarm
        })
    }

    /// Whether `acpi_battery_update` wakes the system for this reading
    /// (`drivers/acpi/battery.c:1186-1188`, pinned v7.4-rc5 fe6ff8d5):
    /// a present battery whose `_BST` reads critical, or whose remaining
    /// capacity is at or below the alarm. A battery that is absent or
    /// whose `_STA` / `_BST` failed returns from the update before the
    /// test, so it never wakes.
    fn wakes_system(&self) -> bool {
        if !matches!(self.present, Ok(true)) {
            return false;
        }
        let view = self.quirked();
        let Ok(state) = &view.status else {
            return false;
        };
        state.state.contains(BatteryStateBits::CRITICAL) || view.at_alarm(state)
    }

    /// One property's sysfs text, from the quirk-corrected values
    /// ([`Self::quirked`]).
    fn property(&self, name: &str) -> Result<String, narf_filesystem::FsError> {
        self.quirked().render(name)
    }

    /// [`Self::property`] on a reading that is already quirk-corrected.
    fn render(&self, name: &str) -> Result<String, narf_filesystem::FsError> {
        use narf_filesystem::FsError;
        if name == "type" {
            return Ok("Battery\n".to_string());
        }
        let present = self.present.map_err(battery_error)?;
        if name == "present" {
            return Ok(format!("{}\n", u8::from(present)));
        }
        if !present {
            return Err(FsError::NoDevice);
        }
        let info = || self.info.as_ref().map_err(|error| battery_error(*error));
        let status = || self.status.as_ref().map_err(|error| battery_error(*error));
        let value = match name {
            "status" => {
                let state = status()?;
                let text = if state.state.contains(BatteryStateBits::DISCHARGING) {
                    if self.system_supplied && state.present_rate == 0 {
                        "Not charging"
                    } else {
                        "Discharging"
                    }
                } else if state.state.contains(BatteryStateBits::CHARGING) {
                    if state.present_rate == 0 {
                        "Not charging"
                    } else {
                        "Charging"
                    }
                } else if state.state.contains(BatteryStateBits::CHARGE_LIMITING) {
                    "Not charging"
                } else if self.charged() {
                    "Full"
                } else {
                    "Not charging"
                };
                return Ok(format!("{text}\n"));
            }
            "capacity" => battery_capacity(info()?, status()?)?,
            "capacity_level" => {
                let state = status()?;
                // Linux order (drivers/acpi/battery.c:316-327, pinned
                // v7.4-rc5 fe6ff8d5): CRITICAL, then LOW when an alarm
                // is present and capacity_now <= alarm, then FULL,
                // then NORMAL.
                let text = if state.state.contains(BatteryStateBits::CRITICAL) {
                    "Critical"
                } else if self.at_alarm(state) {
                    "Low"
                } else if self.charged() {
                    "Full"
                } else {
                    "Normal"
                };
                return Ok(format!("{text}\n"));
            }
            "alarm" => {
                let alarm = self.alarm.ok_or(FsError::NoDevice)?;
                return Ok(format!("{}\n", alarm * 1000));
            }
            "voltage_now" => known_battery_value(status()?.present_voltage)? * 1000,
            "voltage_min_design" => known_battery_value(info()?.design_voltage)? * 1000,
            "cycle_count" => known_battery_value(info()?.cycle_count)?,
            "model_name" => return Ok(format!("{}\n", info()?.model_number)),
            "manufacturer" => return Ok(format!("{}\n", info()?.oem_info)),
            "serial_number" => return Ok(format!("{}\n", info()?.serial_number)),
            "technology" => {
                return Ok(format!(
                    "{}\n",
                    narf_acpi::battery::canonical_technology_name(&info()?.battery_type)
                ));
            }
            _ => {
                let unit = info()?.power_unit;
                let group = if unit == 0 {
                    BATTERY_ENERGY
                } else if unit == 1 {
                    BATTERY_CHARGE
                } else {
                    return Err(FsError::NoDevice);
                };
                if !group.contains(&name) {
                    return Err(FsError::NoDevice);
                }
                let raw = match name {
                    "energy_full" | "charge_full" => info()?.last_full_charge,
                    "energy_full_design" | "charge_full_design" => info()?.design_capacity,
                    "energy_now" | "charge_now" => status()?.remaining_capacity,
                    "power_now" | "current_now" => status()?.present_rate,
                    _ => return Err(FsError::NoDevice),
                };
                if matches!(
                    name,
                    "energy_full" | "charge_full" | "energy_full_design" | "charge_full_design"
                ) && raw == 0
                {
                    return Err(FsError::NoDevice);
                }
                // Both current_now and power_now are unsigned magnitudes in Linux.
                known_battery_value(raw)? * 1000
            }
        };
        Ok(format!("{value}\n"))
    }

    fn uevent(&self, name: &str) -> String {
        let mut event = format!("POWER_SUPPLY_NAME={name}\n");
        let unit = match self.unit() {
            Some(0) => BATTERY_ENERGY,
            Some(1) => BATTERY_CHARGE,
            _ => &[],
        };
        let view = self.quirked();
        for property in BATTERY_COMMON.iter().chain(unit) {
            if let Ok(value) = view.render(property) {
                let value: String = value
                    .trim_end_matches('\n')
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                event.push_str(&format!(
                    "POWER_SUPPLY_{}={value}\n",
                    property.to_ascii_uppercase()
                ));
            }
        }
        event
    }
}

/// No `_BTP` alarm armed (sentinel for the `AtomicU64` alarm state).
const BATTERY_ALARM_NONE: u64 = u64::MAX;

/// Parse an `alarm` store (`"123456\n"` µWh -> raw capacity units).
/// Garbage, a negative, or an empty write is EINVAL — Linux's
/// `alarm_store` (`drivers/acpi/battery.c:777-795`, pinned v7.4-rc5
/// `fe6ff8d5`) runs `kstrtoul`, then `alarm = x / 1000`.
fn parse_alarm_store(data: &[u8]) -> Result<u64, narf_filesystem::FsError> {
    use narf_filesystem::FsError;
    let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
    let microwatt_hours: u64 = text.trim().parse().map_err(|_| FsError::InvalidData)?;
    Ok(microwatt_hours / 1000)
}

struct BatterySupply {
    bat: BatteryDevice,
    cache: SupplyCache<BatteryReading>,
    node: narf_lib::tcb_arena::TcbWeak<narf_filesystem::sysfs::Kobject>,
    unit: core::sync::atomic::AtomicU8,
    unit_publishing: core::sync::atomic::AtomicBool,
    event_queued: core::sync::atomic::AtomicBool,
    /// Current `_BTP` trip point in raw capacity units;
    /// `BATTERY_ALARM_NONE` = no alarm (Linux: `battery->alarm`, 0
    /// when unset — NARF keeps the unset state explicit so an
    /// alarm of 0, which disables the trip point, stays distinct).
    alarm: core::sync::atomic::AtomicU64,
    /// The alarm value `_BTP` was last programmed with;
    /// `BATTERY_ALARM_NONE` = never programmed. Re-programming
    /// happens when this differs from `alarm`.
    armed_alarm: core::sync::atomic::AtomicU64,
}

impl BatterySupply {
    /// Current alarm in raw capacity units, if one is armed.
    fn alarm_value(&self) -> Option<u64> {
        let alarm = self.alarm.load(core::sync::atomic::Ordering::Acquire);
        (alarm != BATTERY_ALARM_NONE).then_some(alarm)
    }

    /// Arm (or re-arm) the `_BTP` trip point from the current
    /// reading. Linux's `acpi_battery_init_alarm`
    /// (`drivers/acpi/battery.c:751-764`): the default alarm is
    /// `design_capacity_warning`, programmed at battery add and
    /// on every info re-read. The default applies only while no
    /// alarm is set — a user-stored alarm is preserved across info
    /// re-reads and only re-programmed. An unknown (`0xFFFFFFFF`)
    /// or zero warning arms nothing: `_BTP(0)` disables the trip
    /// point, which is the same observable state as not
    /// programming it. A failed `_BTP` write leaves the alarm
    /// remembered and the programming retried on the next fresh
    /// reading (the firmware cannot gain a `_BTP` method, but a
    /// swapped battery can carry a different warning).
    fn try_arm(&self, reading: &BatteryReading) {
        use core::sync::atomic::Ordering;
        if self.alarm_value().is_none() {
            if let Ok(info) = reading.info.as_ref() {
                let warning = info.design_capacity_warning;
                if known_battery_value(warning).is_ok() && warning != 0 {
                    self.alarm.store(warning, Ordering::Release);
                }
            }
        }
        if let Some(alarm) = self.alarm_value() {
            if self.armed_alarm.load(Ordering::Acquire) != alarm && self.bat.set_trip(alarm).is_ok()
            {
                self.armed_alarm.store(alarm, Ordering::Release);
            }
        }
    }

    /// Store a new alarm value (raw capacity units): remember it
    /// and program `_BTP` now. Mirrors Linux's `alarm_store`: the
    /// stored value is kept even if `_BTP` fails (the failure is
    /// ignored there too); the next fresh reading retries the
    /// programming.
    fn set_alarm(&self, raw: u64) {
        use core::sync::atomic::Ordering;
        self.alarm.store(raw, Ordering::Release);
        if self.bat.set_trip(raw).is_ok() {
            self.armed_alarm.store(raw, Ordering::Release);
        }
    }

    /// Forget what `_BTP` was programmed with, so the next fresh
    /// reading re-programs it with the current alarm — Linux's
    /// `init_alarm` on an info re-read (`battery.c:1325-1326`).
    /// Called on an InfoChanged notify; the alarm value itself is
    /// preserved, so a user-stored alarm survives.
    fn invalidate_alarm_programming(&self) {
        self.armed_alarm
            .store(BATTERY_ALARM_NONE, core::sync::atomic::Ordering::Release);
    }

    fn reading(self: &Arc<Self>) -> Arc<BatteryReading> {
        let reading = self.cache.read(|| {
            // Only the Arc is taken under the cache lock; the firmware
            // read and the merge run without it.
            let previous = self.cache.value.lock().2.clone();
            BatteryReading::read(&self.bat, self.alarm_value()).keep_last_good(&previous)
        });
        self.try_arm(&reading);
        if let Some(unit) = reading.unit() {
            use core::sync::atomic::Ordering;
            if self.unit.load(Ordering::Acquire) != unit
                && self
                    .unit_publishing
                    .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                if let Some(node) = self.node.upgrade() {
                    let (wanted, old) = if unit == 0 {
                        (BATTERY_ENERGY, BATTERY_CHARGE)
                    } else {
                        (BATTERY_CHARGE, BATTERY_ENERGY)
                    };
                    for name in old {
                        narf_filesystem::sysfs::kobject_remove_attr(&node, name);
                    }
                    for &name in wanted {
                        let supply = self.clone();
                        narf_filesystem::sysfs::kobject_add_fallible_attr(&node, name, move || {
                            supply.reading().property(name)
                        });
                    }
                    self.unit.store(unit, Ordering::Release);
                }
                self.unit_publishing.store(false, Ordering::Release);
                // A previous failed probe may have had no unit-specific
                // files. Tell userspace to rediscover after publishing them.
                self.queue_change();
            }
        }
        reading
    }

    fn changed(self: &Arc<Self>) {
        self.cache.invalidate();
        self.queue_change();
        self.queue_wakeup_check();
    }

    /// The end of `acpi_battery_update` on a battery notify
    /// (`drivers/acpi/battery.c:1186-1188`): read the battery afresh
    /// and, when it is critical or at its alarm, report a wakeup event
    /// on its ACPI device (`acpi_pm_wakeup_event`). The read is AML, so
    /// it runs in a task with its own stack, which sleeps for the EC and for
    /// AML mutexes, never in the notify callback.
    fn queue_wakeup_check(self: &Arc<Self>) {
        let supply = self.clone();
        narf_scheduler::spawn_stackful(async move {
            if supply.reading().wakes_system() {
                crate::acpi_supply_glue::battery_wakeup_event(&supply.bat.path);
            }
        });
    }

    fn queue_change(self: &Arc<Self>) {
        if self
            .event_queued
            .swap(true, core::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let supply = self.clone();
        narf_scheduler::spawn(async move {
            let generation = supply
                .cache
                .generation
                .load(core::sync::atomic::Ordering::Acquire);
            if let Some(node) = supply.node.upgrade() {
                narf_filesystem::sysfs::kobject_emit_uevent(
                    &node,
                    narf_filesystem::uevent::UeventAction::Change,
                );
            }
            // A swap, not a store: a change that found the event still queued
            // is visible to the look below.
            supply
                .event_queued
                .swap(false, core::sync::atomic::Ordering::AcqRel);
            if supply
                .cache
                .generation
                .load(core::sync::atomic::Ordering::Acquire)
                != generation
            {
                supply.queue_change();
            }
        });
    }
}

/// One enumerated `PNP0C0A` battery. Like Linux's `struct acpi_battery`
/// it outlives its `power_supply`: `acpi_battery_update`
/// (drivers/acpi/battery.c) registers the supply only while `_STA`
/// reports the battery installed (`sysfs_add_battery`), unregisters it
/// when the battery goes away (`sysfs_remove_battery`), and leaves it
/// alone when `_STA` cannot be read. Every battery notify re-runs that
/// check (the resume re-read fans out through the same notify), so a
/// battery pulled at runtime loses `BAT<n>` and one inserted gains it.
struct BatterySlot {
    bat: BatteryDevice,
    /// `acpi_device_bid` of the battery, e.g. `BAT0`.
    name: TcbString,
    /// The published supply, while the battery is present.
    supply: IrqSafeSpinLock<Option<Arc<BatterySupply>>>,
    /// The `_BTP` alarm across a removal (`battery->alarm` belongs to
    /// `struct acpi_battery`, not to its power_supply), so a stored
    /// alarm is programmed again when the battery comes back.
    alarm: core::sync::atomic::AtomicU64,
    /// An update was requested since the running one started.
    update_pending: core::sync::atomic::AtomicBool,
    /// One update runs at a time; it owns registration.
    update_running: core::sync::atomic::AtomicBool,
}

impl BatterySlot {
    fn new(bat: BatteryDevice) -> Self {
        let name = TcbString::copy_from_str(&narf_aml::acpi_scan::acpi_device_bid(&bat.path));
        Self {
            bat,
            name,
            supply: IrqSafeSpinLock::new(None),
            alarm: core::sync::atomic::AtomicU64::new(BATTERY_ALARM_NONE),
            update_pending: core::sync::atomic::AtomicBool::new(false),
            update_running: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The published supply, if any.
    fn supply(&self) -> Option<Arc<BatterySupply>> {
        self.supply.lock().clone()
    }

    /// Ask for an update; `true` when the caller now owns running it
    /// (then it must call [`Self::drain_updates`]).
    fn request_update(&self) -> bool {
        use core::sync::atomic::Ordering;
        self.update_pending.store(true, Ordering::SeqCst);
        !self.update_running.swap(true, Ordering::SeqCst)
    }

    /// Run updates until no request is left. Only the owner of
    /// `update_running` calls this, so registration never races.
    fn drain_updates(&self) {
        use core::sync::atomic::Ordering;
        loop {
            self.update_pending.store(false, Ordering::SeqCst);
            self.update(self.bat.present());
            self.update_running.store(false, Ordering::SeqCst);
            if !self.update_pending.load(Ordering::SeqCst)
                || self.update_running.swap(true, Ordering::SeqCst)
            {
                return;
            }
        }
    }

    /// Re-check presence from a task with its own stack: `_STA` is AML,
    /// which sleeps, and must not run in the notify callback.
    fn queue_update(self: &Arc<Self>) {
        if self.request_update() {
            let slot = self.clone();
            narf_scheduler::spawn_stackful(async move { slot.drain_updates() });
        }
    }

    /// `acpi_battery_update` for one `_STA` read: publish the supply
    /// when the battery is present and has none, drop it when the
    /// battery is gone, and change nothing when `_STA` failed. A supply
    /// that stays gets the change uevent (`power_supply_changed`).
    fn update(&self, present: Result<bool, crate::battery::BatteryError>) {
        let current = self.supply();
        match (present, current) {
            (Ok(true), None) => {
                let published = self.publish();
                *self.supply.lock() = published;
            }
            (Ok(false), Some(_)) => {
                let gone = self.supply.lock().take();
                if let Some(supply) = gone {
                    self.alarm.store(
                        supply.alarm.load(core::sync::atomic::Ordering::Acquire),
                        core::sync::atomic::Ordering::Release,
                    );
                    self.unpublish(&supply);
                }
            }
            (Ok(true) | Err(_), Some(supply)) => supply.changed(),
            (Ok(false) | Err(_), None) => {}
        }
    }

    /// `sysfs_add_battery`: the supply directory, its attributes, the
    /// hooks, and `KOBJ_ADD`. Failed initial info is retried by the
    /// bounded lazy cache and notifications; unit-specific files appear
    /// when a successful read identifies their units. `None` when the
    /// class already has a supply of this name (`power_supply_register`
    /// fails with `-EEXIST`).
    fn publish(&self) -> Option<Arc<BatterySupply>> {
        let name = String::from(self.name.as_str());
        let kobj = crate::acpi_supply_glue::battery_supply_dir(&self.bat.path, &name)?;
        let alarm = self.alarm.load(core::sync::atomic::Ordering::Acquire);
        let initial =
            BatteryReading::read(&self.bat, (alarm != BATTERY_ALARM_NONE).then_some(alarm));
        let supply = Arc::new(BatterySupply {
            bat: self.bat.clone(),
            cache: SupplyCache::new(initial),
            node: TcbArc::downgrade(&kobj),
            unit: core::sync::atomic::AtomicU8::new(0xff),
            unit_publishing: core::sync::atomic::AtomicBool::new(false),
            event_queued: core::sync::atomic::AtomicBool::new(false),
            alarm: core::sync::atomic::AtomicU64::new(alarm),
            // Programmed again on the first fresh reading, as Linux's
            // `acpi_battery_init_alarm` on every (re-)add.
            armed_alarm: core::sync::atomic::AtomicU64::new(BATTERY_ALARM_NONE),
        });
        for &name in BATTERY_COMMON {
            let supply = supply.clone();
            narf_filesystem::sysfs::kobject_add_fallible_attr(&kobj, name, move || {
                supply.reading().property(name)
            });
        }
        // Writable `alarm` (0644 in Linux, `drivers/acpi/battery.c:766-800`):
        // the `_BTP` trip point in µWh, µWh in / µWh÷1000 out. Registered
        // for every battery, like Linux's static attr group; it reads 0
        // until an alarm is armed. The store keeps the value even when
        // `_BTP` fails (Linux ignores that failure too) and the next
        // fresh reading retries the programming.
        {
            let show_supply = supply.clone();
            let store_supply = supply.clone();
            kobject_add_writable_attr(
                &kobj,
                "alarm",
                move || {
                    show_supply
                        .alarm_value()
                        .map_or_else(|| "0\n".to_string(), |alarm| format!("{}\n", alarm * 1000))
                },
                move |data| {
                    let raw = parse_alarm_store(data)?;
                    store_supply.set_alarm(raw);
                    Ok(())
                },
            );
        }
        let _ = supply.reading();
        // Preserve the existing store, synthetic UUID handling and netlink path;
        // replace its static show callback with the same live snapshot as attrs.
        narf_filesystem::sysfs::kobject_add_uevent_attr(&kobj, String::new());
        let event_supply = supply.clone();
        let event_name = name.clone();
        kobject_add_attr(&kobj, "uevent", move || {
            event_supply.reading().uevent(&event_name)
                + &crate::power_supply_ext::uevent_lines(&event_name)
        });
        // Battery hooks (charge-control extensions) attach from here on.
        crate::power_supply_ext::battery_published(&name, &self.bat.path, &kobj);
        narf_filesystem::sysfs::kobject_emit_uevent(
            &kobj,
            narf_filesystem::uevent::UeventAction::Add,
        );
        Some(supply)
    }

    /// `sysfs_remove_battery`: the hooks go first
    /// (`battery_hook_remove_battery`), then the supply
    /// (`power_supply_unregister`).
    fn unpublish(&self, supply: &BatterySupply) {
        crate::power_supply_ext::battery_unpublished(&self.name);
        if let Some(node) = supply.node.upgrade() {
            crate::acpi_supply_glue::battery_supply_dir_remove(&self.bat.path, &node);
        }
    }
}

/// Bind the battery driver to an enumerated battery and publish its
/// supply while `_STA` reports it present (see [`BatterySlot`]). The
/// supply is named after the battery's ACPI device (`acpi_device_bid`,
/// `sysfs_add_battery`), e.g. `BAT0`, in the units its real info reports.
pub fn register_battery_sysfs(bat: BatteryDevice) {
    let slot = Arc::new(BatterySlot::new(bat));
    let notified = slot.clone();
    crate::battery::subscribe(move |event| {
        // Drop the cached reading now, so a read racing the update
        // below sees fresh firmware state, not the pre-notify one.
        if let Some(supply) = notified.supply() {
            if *event == crate::battery::BatteryTripEvent::InfoChanged {
                supply.invalidate_alarm_programming();
            }
            supply.cache.invalidate();
        }
        notified.queue_update();
    });
    if slot.request_update() {
        slot.drain_updates();
    }
}

/// Enumerated mains adapter with a real cached `_PSR` value. Firmware errors
/// remain errors in sysfs and are omitted from its self-consistent uevent.
/// The supply is named after the adapter's ACPI device (`acpi_device_bid`,
/// `acpi_ac_probe`), e.g. `ACAD`.
pub fn register_ac_sysfs(adapter: AcAdapter) {
    // Linux acpi_ac_probe checks _PSR before creating the power_supply.
    // Keep this read for the initial cache; do not evaluate the EC twice.
    let Ok(initial) = adapter.present() else {
        return;
    };
    let name = narf_aml::acpi_scan::acpi_device_bid(&adapter.path);
    let Some(kobj) = crate::acpi_supply_glue::ac_supply_dir(&adapter.path, &name) else {
        return;
    };
    kobject_add_attr(&kobj, "type", || "Mains\n".to_string());
    let cache = Arc::new(SupplyCache::new(Ok(initial)));
    let read_adapter = adapter.clone();
    let read_cache = cache.clone();
    narf_filesystem::sysfs::kobject_add_fallible_attr(&kobj, "online", move || {
        (*read_cache.read(|| read_adapter.present()))
            .map(|online| format!("{}\n", u8::from(online)))
            .map_err(|_| narf_filesystem::FsError::Io(narf_block::BlockError::IOError))
    });
    narf_filesystem::sysfs::kobject_add_uevent_attr(&kobj, String::new());
    let event_cache = cache.clone();
    kobject_add_attr(&kobj, "uevent", move || {
        let mut event = format!("POWER_SUPPLY_NAME={name}\nPOWER_SUPPLY_TYPE=Mains\n");
        if let Ok(online) = *event_cache.read(|| adapter.present()) {
            event.push_str(&format!("POWER_SUPPLY_ONLINE={}\n", u8::from(online)));
        }
        event
    });
    let weak = TcbArc::downgrade(&kobj);
    crate::ac::subscribe(move |_| {
        cache.invalidate();
        let weak = weak.clone();
        narf_scheduler::spawn(async move {
            if let Some(node) = weak.upgrade() {
                narf_filesystem::sysfs::kobject_emit_uevent(
                    &node,
                    narf_filesystem::uevent::UeventAction::Change,
                );
            }
        });
    });
}

// ── thermal class ─────────────────────────────────────────────────────

/// Per-zone `policy`/`mode` state (`tz->governor`, `tz->mode`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ThermalZoneSysfsState {
    pub policy: &'static str,
    pub enabled: bool,
}

static THERMAL_ZONE_STATES: IrqSafeSpinLock<
    narf_lib::tcb_arena::TcbVec<(u32, Arc<IrqSafeSpinLock<ThermalZoneSysfsState>>)>,
> = IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Current `policy`/`mode` of `thermal_zone<index>`, for the cooling
/// governor to consume; `None` before the zone is registered.
pub fn thermal_zone_policy_mode(index: u32) -> Option<ThermalZoneSysfsState> {
    THERMAL_ZONE_STATES
        .lock()
        .iter()
        .find(|(i, _)| *i == index)
        .map(|(_, s)| *s.lock())
}

/// Register `/sys/devices/virtual/thermal/thermal_zone<n>/` (and its
/// `/sys/class/thermal/thermal_zone<n>` link) for `zone`.
///
/// Linux ref: `drivers/thermal/thermal_sysfs.c` — attrs registered via
/// `device_create_file` calls in `thermal_zone_device_register_with_trips`
/// (thermal_core.c), exposing the callbacks described at the top of
/// `thermal_sysfs.c`. The zone has no parent device, so `device_register`
/// places it under `/sys/devices/virtual/thermal`.
pub fn register_thermal_zone_sysfs(zone: ThermalZone, index: u32) {
    let node_name = format!("thermal_zone{}", index);
    let Some(kobj) =
        narf_filesystem::sysfs::class_glue::class_device_virtual("thermal", &node_name)
    else {
        return;
    };
    crate::acpi_supply_glue::thermal_zone_links(&zone.path, &kobj);

    // "type" → `tz->type`: `acpi_thermal_register_thermal_zone`
    // (drivers/acpi/thermal.c) registers every ACPI zone as "acpitz".
    kobject_add_attr(&kobj, "type", || "acpitz\n".to_string());

    // "temp" → milli-degrees Celsius, from _TMP deciKelvin.
    // Linux ref: `temp_show` at thermal_sysfs.c:36 — calls
    //   `thermal_zone_get_temp` which evaluates _TMP and converts to
    //   milli-C (×100 − 273_150).  Our `temperature_c_milli()` does
    //   the same conversion.
    let zone_tmp = zone.clone();
    kobject_add_attr(&kobj, "temp", move || {
        let milli = zone_tmp.temperature_c_milli().unwrap_or(0);
        format!("{}\n", milli)
    });

    // "policy" (rw): Linux `policy_show/store` (thermal_sysfs.c).
    // Default "step_wise"; a store must name an available policy or
    // it is EINVAL and the current policy stands.
    let state = Arc::new(IrqSafeSpinLock::new(ThermalZoneSysfsState {
        policy: "step_wise",
        enabled: true,
    }));
    {
        let mut states = THERMAL_ZONE_STATES.lock();
        if let Some((_, slot)) = states.iter_mut().find(|(i, _)| *i == index) {
            *slot = state.clone();
        } else {
            states.push((index, state.clone()));
        }
    }
    let policy_read = state.clone();
    let policy_write = state.clone();
    kobject_add_writable_attr(
        &kobj,
        "policy",
        move || format!("{}\n", policy_read.lock().policy),
        move |data| {
            let name = core::str::from_utf8(data)
                .map_err(|_| narf_filesystem::FsError::InvalidData)?
                .trim();
            let policy: &'static str = match name {
                "step_wise" => "step_wise",
                "user_space" => "user_space",
                _ => return Err(narf_filesystem::FsError::InvalidData),
            };
            policy_write.lock().policy = policy;
            Ok(())
        },
    );

    // "available_policies" → "step_wise user_space\n"
    // Linux ref: `available_policies_show` at thermal_sysfs.c:220.
    kobject_add_attr(&kobj, "available_policies", || {
        "step_wise user_space\n".to_string()
    });

    // "mode" (rw): Linux `mode_show/store` (thermal_sysfs.c) —
    // "enabled"/"disabled" (`tz->mode`); anything else is EINVAL.
    let mode_read = state.clone();
    let mode_write = state;
    kobject_add_writable_attr(
        &kobj,
        "mode",
        move || {
            if mode_read.lock().enabled {
                "enabled\n".to_string()
            } else {
                "disabled\n".to_string()
            }
        },
        move |data| {
            let name = core::str::from_utf8(data)
                .map_err(|_| narf_filesystem::FsError::InvalidData)?
                .trim();
            let enabled = match name {
                "enabled" => true,
                "disabled" => false,
                _ => return Err(narf_filesystem::FsError::InvalidData),
            };
            mode_write.lock().enabled = enabled;
            Ok(())
        },
    );

    // trip_point_<i>_{type,temp,hyst} — one triple per declared trip.
    // Linux ref: `trip_point_type_show` (line 95), `trip_point_temp_show`
    //   (line 140), `trip_point_hyst_show` (line 186) in thermal_sysfs.c.
    //   The type strings: "critical", "hot", "passive", "active".
    //   NARF reads all trips from `zone.trip_points()` once and
    //   generates attrs for each declared trip in priority order:
    //   critical, hot, passive, active[0..9].
    register_trip_point_attrs(&kobj, &zone);
}

/// Register trip-point attribute triples on `kobj` by reading the zone
/// once and generating the right number of `trip_point_<i>_*` attrs.
///
/// Linux registers the trip attrs in `thermal_zone_device_register_with_trips`
/// (thermal_core.c), walking `tz->trips[i]` in order.
fn register_trip_point_attrs(kobj: &narf_filesystem::sysfs::Kobject, zone: &ThermalZone) {
    // Snapshot trips once at registration time.  The trip temperatures
    // are static firmware values (_CRT, _PSV, _ACx) that don't change
    // at runtime on any known ACPI firmware, so snapshotting is correct.
    let trips: ThermalTripPoints = zone.trip_points();

    // Build an ordered list: (type_str, temp_milli_c).
    // Linux trip priority: critical > hot > passive > active (low..high index).
    let mut ordered: Vec<(&'static str, i32)> = Vec::new();

    if let Some(t) = trips.critical_milli_c {
        ordered.push(("critical", t));
    }
    if let Some(t) = trips.hot_milli_c {
        ordered.push(("hot", t));
    }
    if let Some(t) = trips.passive_milli_c {
        ordered.push(("passive", t));
    }
    for t in trips.active_milli_c.iter().flatten().copied() {
        ordered.push(("active", t));
    }

    // Registered attr names must be `&'static str`. We use a compile-time
    // table of the trip-point triples for i = 0..11 (12 entries covers
    // any realistic DSDT: 1 CRT + 1 HOT + 1 PSV + 9 ACx = 12 max).
    const TRIP_ATTR_NAMES: &[(&str, &str, &str)] = &[
        (
            "trip_point_0_type",
            "trip_point_0_temp",
            "trip_point_0_hyst",
        ),
        (
            "trip_point_1_type",
            "trip_point_1_temp",
            "trip_point_1_hyst",
        ),
        (
            "trip_point_2_type",
            "trip_point_2_temp",
            "trip_point_2_hyst",
        ),
        (
            "trip_point_3_type",
            "trip_point_3_temp",
            "trip_point_3_hyst",
        ),
        (
            "trip_point_4_type",
            "trip_point_4_temp",
            "trip_point_4_hyst",
        ),
        (
            "trip_point_5_type",
            "trip_point_5_temp",
            "trip_point_5_hyst",
        ),
        (
            "trip_point_6_type",
            "trip_point_6_temp",
            "trip_point_6_hyst",
        ),
        (
            "trip_point_7_type",
            "trip_point_7_temp",
            "trip_point_7_hyst",
        ),
        (
            "trip_point_8_type",
            "trip_point_8_temp",
            "trip_point_8_hyst",
        ),
        (
            "trip_point_9_type",
            "trip_point_9_temp",
            "trip_point_9_hyst",
        ),
        (
            "trip_point_10_type",
            "trip_point_10_temp",
            "trip_point_10_hyst",
        ),
        (
            "trip_point_11_type",
            "trip_point_11_temp",
            "trip_point_11_hyst",
        ),
    ];

    for (i, (type_str, temp_milli)) in ordered.iter().enumerate() {
        if i >= TRIP_ATTR_NAMES.len() {
            break;
        }
        let (name_type, name_temp, name_hyst) = TRIP_ATTR_NAMES[i];
        let ts: &'static str = type_str;
        let tm = *temp_milli;

        kobject_add_attr(kobj, name_type, move || format!("{}\n", ts));
        kobject_add_attr(kobj, name_temp, move || format!("{}\n", tm));
        // hysteresis: 0 unless firmware provides _HTx (rare; omit).
        // Linux ref: `trip_point_hyst_show` at thermal_sysfs.c:186.
        kobject_add_attr(kobj, name_hyst, || "0\n".to_string());
    }
}

/// Register `/sys/devices/virtual/thermal/cooling_device<n>/` (and its
/// `/sys/class/thermal/cooling_device<n>` link) for one cooling device.
///
/// Linux ref: `thermal_cooling_device_register` + `thermal_sysfs.c`:
///   `max_state_show` (line 511), `cur_state_show/store` (lines 519/533),
///   `type_show` (thermal_sysfs.c). The device has no parent, so it sits
///   under `/sys/devices/virtual/thermal`.
///
/// Returns the `CoolingDeviceNode` so callers can read/write `cur_state`.
pub fn register_cooling_device_sysfs(dev: CoolingDeviceNode, index: u32) -> CoolingDeviceNode {
    let node_name = format!("cooling_device{}", index);
    let Some(kobj) =
        narf_filesystem::sysfs::class_glue::class_device_virtual("thermal", &node_name)
    else {
        return dev;
    };

    let dev_type = dev.dev_type;
    kobject_add_attr(&kobj, "type", move || format!("{}\n", dev_type));

    let max_state = dev.max_state;
    kobject_add_attr(&kobj, "max_state", move || format!("{}\n", max_state));

    // Linux `cur_state_store` (thermal_sysfs.c): parse an unsigned
    // state; above `max_state` is `-EINVAL` and leaves the device
    // untouched, otherwise `set_cur_state` drives the new level.
    let cur_read = dev.cur_state.clone();
    let cur_write = dev.cur_state.clone();
    kobject_add_writable_attr(
        &kobj,
        "cur_state",
        move || format!("{}\n", *cur_read.lock()),
        move |data| {
            let state = parse_u64_store(data)?;
            if state > max_state {
                return Err(narf_filesystem::FsError::InvalidData);
            }
            *cur_write.lock() = state;
            Ok(())
        },
    );

    dev
}

// ── EC class (debug surface) ──────────────────────────────────────────

/// Register `/sys/class/ec/ec0/` — debug surface for the ACPI EC.
///
/// Exposes:
///   - `state`     — comma-separated `data_port,cmd_port,status_byte_hex`.
///     Linux exposes `/sys/kernel/debug/ec/ec0/{gpe,io,state}`;
///     we collapse into a single `state` attr since NARF
///     has no debugfs split.
///   - `gpe`       — EC GPE bit (decimal), `unknown` when not bound.
///   - `address`   — `data,cmd` ports in hex (read-only convenience).
///
/// Linux ref: `drivers/acpi/ec_sysfs.c` (`gpe_show`, `state_show`).
pub fn register_ec_sysfs() {
    if !narf_aml::ec::enabled() {
        return;
    }
    let class = class_register("ec");
    let kobj = class_device_register(class, "ec0");

    kobject_add_attr(&kobj, "state", || match narf_aml::ec::ports() {
        Some((data, cmd)) => match narf_aml::ec::status() {
            Ok(s) => format!("{:#06x},{:#06x},{:#04x}\n", data, cmd, s),
            Err(_) => format!("{:#06x},{:#06x},??\n", data, cmd),
        },
        None => "unbound\n".to_string(),
    });

    kobject_add_attr(&kobj, "address", || match narf_aml::ec::ports() {
        Some((data, cmd)) => format!("{:#06x},{:#06x}\n", data, cmd),
        None => "unbound\n".to_string(),
    });

    kobject_add_attr(&kobj, "gpe", || {
        // ACPI EC `_GPE` bit. The platform driver caches it; we
        // re-read via the AML namespace for the sysfs attribute.
        match narf_aml::find_device_by_hid("PNP0C09") {
            Some(d) => {
                let path = format!("{}._GPE", d.path);
                match narf_aml::eval::evaluate_method(&path, &[]) {
                    Ok(v) => format!("{}\n", v.as_integer()),
                    Err(_) => "unknown\n".to_string(),
                }
            }
            None => "unknown\n".to_string(),
        }
    });
}

// ── /sys/power/state ──────────────────────────────────────────────────
//
// Linux ref: `kernel/power/main.c` — the `power` kobj at the sysfs
// root with a writable `state` attr (`state_show` / `state_store`).
// This is the userspace suspend trigger: before it, nothing in
// userspace could request a sleep transition at all.
//
// Access control is the file itself: like every writable sysfs
// attr, `state` is reported root-owned 0644 by the generic sysfs
// FileOps, and for a path-reachable file that mode/ownership pair
// IS the access decision (see the `Mode::FILE_RW` note in
// narf-filesystem) — the same discipline as Linux's root-owned
// /sys/power/state, and the analogue of the reboot handler's
// CAP_SYS_BOOT gate for this surface. The store therefore does not
// (and, receiving only bytes, cannot) re-check credentials; it
// validates the request and forwards it to the policy path via
// `crate::sleep_request`.

/// `state_show`: the sleep states that can be entered now,
/// space-separated, newline-terminated — `freeze` when s2idle is
/// available, `mem` when the `mem_sleep` choice is ([`crate::mem_sleep`]).
/// Nothing else is ever listed:
/// an unsupported state must not be writable either (see store).
fn power_state_show() -> String {
    let mut out = String::new();
    if crate::sleep_request::SleepState::Freeze.supported() {
        out.push_str(crate::sleep_request::SleepState::Freeze.name());
    }
    if crate::sleep_request::SleepState::Mem.supported() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(crate::sleep_request::SleepState::Mem.name());
    }
    if crate::hibernate::available() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(crate::sleep_request::SleepState::Disk.name());
    }
    // `if (s != buf) *(s-1) = '\n'`: with no state the file reads empty.
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// `state_store`: decode the label, up to an optional newline, and
/// queue the corresponding sleep request with the policy path.
///
/// Errors mirror Linux: autosleep active → `EBUSY` (`Busy`); unknown or
/// unsupported state → `EINVAL` (`InvalidData`), but `disk` → `EPERM`
/// (`OperationNotPermitted`, `hibernate()` without
/// `hibernation_available()`); suspend-to-idle under a `pm_test` level it has
/// no step for → `EAGAIN` (`TryAgain`). NARF's own: no policy consumer
/// installed → `ENODEV` (`NoDevice`); consumer refusal → `EPERM`. A
/// successful write means the request was *queued* — execution is the policy
/// executor's, under its own capability (see `crate::sleep_request` module
/// docs for why the write does not block until resume as Linux's does).
fn power_state_store(data: &[u8]) -> Result<(), narf_filesystem::FsError> {
    use crate::sleep_request::{request_sleep, SleepRequestError, SleepState};
    use narf_filesystem::FsError;

    if crate::autosleep::state() != crate::autosleep::Autosleep::Off {
        return Err(FsError::Busy);
    }
    let label = core::str::from_utf8(crate::sysfs_power::first_line(data))
        .map_err(|_| FsError::InvalidData)?;
    let state = SleepState::parse(label).ok_or(FsError::InvalidData)?;
    match request_sleep(state) {
        Ok(()) => Ok(()),
        Err(SleepRequestError::Unsupported) if state == SleepState::Disk => {
            Err(FsError::OperationNotPermitted)
        }
        Err(SleepRequestError::Unsupported) => Err(FsError::InvalidData),
        Err(SleepRequestError::UnsupportedTest) => Err(FsError::TryAgain),
        Err(SleepRequestError::NoConsumer) => Err(FsError::NoDevice),
        Err(SleepRequestError::Refused) => Err(FsError::OperationNotPermitted),
    }
}

/// Register `/sys/power/state`. Called from
/// [`populate_power_supply_and_thermal`] so the existing Stage::Late
/// "power-sysfs-bridge" initcall remains the single population
/// entry for everything in this module.
pub fn populate_power_state() {
    let root = get_root();
    let power = get_or_create_child(&root, "power");
    kobject_add_writable_attr(&power, "state", power_state_show, power_state_store);
    crate::sysfs_power::populate(&power);
}

// ── Top-level populate ────────────────────────────────────────────────

/// Discover and register all ACPI batteries, AC adapters, and thermal
/// zones into sysfs.  Called once from the power initcall.
///
/// Cooling devices are registered separately via
/// `register_cooling_device_sysfs`; this function only does the
/// read-only sensor/status side.
pub fn populate_power_supply_and_thermal() {
    // Batteries: PNP0C0A devices → <ACPI device>/power_supply/<bid>/
    for bat in crate::battery::enumerate() {
        register_battery_sysfs(bat);
    }

    // AC adapters: one /sys/class/power_supply/<bid>/ per ACPI0003
    // device that probed, named after its ACPI device name (e.g. ACAD),
    // as Linux. An adapter whose `_PSR` fails at probe gets none.
    for ac in crate::ac::adapters() {
        register_ac_sysfs(ac);
    }

    // Thermal zones → /sys/devices/virtual/thermal/thermal_zone<n>/
    for (i, zone) in crate::acpi_thermal::enumerate().into_iter().enumerate() {
        register_thermal_zone_sysfs(zone, i as u32);
    }

    // EC debug surface: /sys/class/ec/ec0/
    register_ec_sysfs();

    // /sys/devices/system/cpu/cpuidle/ and cpuN/cpuidle/stateK/.
    crate::cpuidle_sysfs::register();

    // Userspace suspend trigger: /sys/power/state (not a class
    // tree — a top-level `power` kobject, as in Linux).
    populate_power_state();
}

// ── cpufreq policy attributes ────────────────────────────────────────
//
// Linux `Documentation/admin-guide/pm/cpufreq.rst`: per-CPU policy
// attributes under `/sys/devices/system/cpu/cpuN/cpufreq/`.
// `cpu_frequency::start()` already owns `scaling_cur_freq` on the
// same kobject (registered from the telemetry initcall); this
// section adds the remaining policy attributes — including the
// writable `scaling_governor` — and must NOT re-register
// `scaling_cur_freq`.

/// Parse an unsigned sysfs store (`"123456\n"` → 123456): cpufreq
/// kHz limits (x86_64) and the thermal cooling `cur_state`
/// (arch-neutral), so this helper is not arch-gated. Garbage or an
/// empty write is EINVAL.
fn parse_u64_store(data: &[u8]) -> Result<u64, narf_filesystem::FsError> {
    use narf_filesystem::FsError;
    let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
    text.trim().parse::<u64>().map_err(|_| FsError::InvalidData)
}

/// On x86 each logical CPU has a policy of its own. Both telemetry and
/// governor controls use the policy object, regardless of initcall order.
#[cfg(target_arch = "x86_64")]
pub(crate) fn cpufreq_policy(
    cpu_dir: &TcbTcbArc<narf_filesystem::sysfs::Kobject>,
    cpu: u32,
) -> TcbArc<narf_filesystem::sysfs::Kobject> {
    cpufreq_policy_dir(cpu_dir, cpu, core::iter::once(cpu))
}

/// The directory of policy `number`, and the symlink to it from each of `cpus`, the
/// CPUs that it governs (`add_cpu_dev_symlink` of drivers/cpufreq/cpufreq.c).
pub(crate) fn cpufreq_policy_dir(
    cpu_dir: &TcbArc<narf_filesystem::sysfs::Kobject>,
    number: u32,
    cpus: impl Iterator<Item = u32>,
) -> TcbArc<narf_filesystem::sysfs::Kobject> {
    let policies = get_or_create_child(cpu_dir, "cpufreq");
    let name = alloc::format!("policy{number}");
    let policy = get_or_create_child(&policies, &name);
    for cpu in cpus {
        let device = get_or_create_child(cpu_dir, &alloc::format!("cpu{cpu}"));
        device.add_symlink("cpufreq", alloc::format!("../cpufreq/{name}"));
    }
    policy
}

/// Register the Linux cpufreq controls on this CPU's policy.
#[cfg(target_arch = "x86_64")]
pub fn register_cpufreq_cpu(cpu_dir: &TcbTcbArc<narf_filesystem::sysfs::Kobject>, cpu: u32) {
    use narf_filesystem::FsError;
    let policy = cpufreq_policy(cpu_dir, cpu);

    // scaling_governor (rw): the Linux governor name. amd-pstate has
    // the performance and powersave policies; on the other backends
    // `schedutil` is NARF's Balanced. An unknown name is EINVAL, as is a
    // CPU without a policy.
    kobject_add_writable_attr(
        &policy,
        "scaling_governor",
        move || {
            crate::cpufreq::current_perf(cpu)
                .map(|p| alloc::format!("{}\n", crate::cpufreq::policy_linux_name(p.policy)))
                .unwrap_or_default()
        },
        move |data: &[u8]| {
            let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
            crate::cpufreq::store_governor(cpu, text.trim())
                .map_err(crate::cpufreq_common::store_error)
        },
    );

    // scaling_available_governors (ro): the active driver's.
    kobject_add_attr(&policy, "scaling_available_governors", || {
        alloc::format!("{}\n", crate::cpufreq::available_governors())
    });

    // ondemand/ + conservative/ tunable groups (rw, #4085
    // remainder): Linux publishes the dbs governor's group under
    // the policy while that governor is selected; NARF registers
    // both groups unconditionally on acpi-cpufreq policies (the
    // only backend offering the generic governors) so the ABI
    // files exist before selection, with Linux defaults and
    // validation in `cpufreq::store_dbs_tunable`.
    if crate::cpufreq::backend() == crate::cpufreq::Backend::AcpiPss {
        for (gov, group, names) in [
            (
                crate::cpufreq::DbsGovernor::Ondemand,
                "ondemand",
                ["sampling_rate", "up_threshold", "down_differential"].as_slice(),
            ),
            (
                crate::cpufreq::DbsGovernor::Conservative,
                "conservative",
                [
                    "sampling_rate",
                    "up_threshold",
                    "down_threshold",
                    "freq_step",
                ]
                .as_slice(),
            ),
        ] {
            let dir = get_or_create_child(&policy, group);
            for &name in names {
                kobject_add_writable_attr(
                    &dir,
                    name,
                    move || {
                        crate::cpufreq::dbs_tunable(gov, name)
                            .map(|v| alloc::format!("{v}\n"))
                            .unwrap_or_default()
                    },
                    move |data: &[u8]| {
                        let value = parse_u64_store(data)?;
                        let value = u32::try_from(value).map_err(|_| FsError::InvalidData)?;
                        crate::cpufreq::store_dbs_tunable(gov, name, value)
                            .map_err(|()| FsError::InvalidData)
                    },
                );
            }
        }
    }

    // scaling_driver (ro): intel_pstate / amd-pstate-epp / acpi-cpufreq.
    kobject_add_attr(&policy, "scaling_driver", move || {
        crate::cpufreq::scaling_driver_name()
            .map(|name| alloc::format!("{name}\n"))
            .unwrap_or_default()
    });

    // cpuinfo_cur_freq (ro): measured busy frequency, or empty
    // while unavailable (same convention as scaling_cur_freq).
    kobject_add_attr(&policy, "cpuinfo_cur_freq", move || {
        crate::cpu_frequency::current_khz(cpu)
            .map(|khz| alloc::format!("{khz}\n"))
            .unwrap_or_default()
    });

    // cpuinfo_min_freq / cpuinfo_max_freq (ro): hardware limits.
    kobject_add_attr(&policy, "cpuinfo_min_freq", move || {
        crate::cpufreq::cpuinfo_khz_range(cpu)
            .map(|(min, _)| alloc::format!("{min}\n"))
            .unwrap_or_default()
    });
    kobject_add_attr(&policy, "cpuinfo_max_freq", move || {
        crate::cpufreq::cpuinfo_khz_range(cpu)
            .map(|(_, max)| alloc::format!("{max}\n"))
            .unwrap_or_default()
    });

    // cpuinfo_transition_latency (ro): -1 = unknown (CPUFREQ_ETERNAL).
    kobject_add_attr(&policy, "cpuinfo_transition_latency", || "-1\n".to_string());

    // scaling_min_freq / scaling_max_freq (rw): the policy's limits.
    // On amd-pstate a store is a frequency request that stays with the
    // policy; on the other backends it moves one bound of the window,
    // keeping the other, and an inverted window is EINVAL.
    kobject_add_writable_attr(
        &policy,
        "scaling_min_freq",
        move || {
            crate::cpufreq::window_khz(cpu)
                .map(|(min, _)| alloc::format!("{min}\n"))
                .unwrap_or_default()
        },
        move |data: &[u8]| {
            crate::cpufreq::store_scaling_min_khz(cpu, parse_u64_store(data)?)
                .map_err(crate::cpufreq_common::store_error)
        },
    );
    kobject_add_writable_attr(
        &policy,
        "scaling_max_freq",
        move || {
            crate::cpufreq::window_khz(cpu)
                .map(|(_, max)| alloc::format!("{max}\n"))
                .unwrap_or_default()
        },
        move |data: &[u8]| {
            crate::cpufreq::store_scaling_max_khz(cpu, parse_u64_store(data)?)
                .map_err(crate::cpufreq_common::store_error)
        },
    );

    // EPP attributes: only for the HWP / CPPC backends — Linux
    // adds them only for intel_pstate / amd-pstate-epp.
    if matches!(
        crate::cpufreq::backend(),
        crate::cpufreq::Backend::IntelHwp | crate::cpufreq::Backend::AmdCppc
    ) {
        kobject_add_writable_attr(
            &policy,
            "scaling_setspeed",
            move || {
                crate::cpufreq::userspace_speed_khz(cpu).map_or_else(
                    || String::from("<unsupported>\n"),
                    |khz| alloc::format!("{khz}\n"),
                )
            },
            move |data| {
                let khz =
                    u32::try_from(parse_u64_store(data)?).map_err(|_| FsError::InvalidData)?;
                crate::cpufreq::set_userspace_speed(cpu, khz).map_err(|_| FsError::InvalidData)
            },
        );
        // The store first, then the show that may fail (amd-pstate's
        // -EINVAL for an EPP without a name) over its placeholder.
        kobject_add_writable_attr(
            &policy,
            "energy_performance_preference",
            String::new,
            move |data: &[u8]| {
                let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
                crate::cpufreq::store_epp(cpu, text.trim())
                    .map_err(crate::cpufreq_common::store_error)
            },
        );
        narf_filesystem::sysfs::kobject_add_fallible_attr(
            &policy,
            "energy_performance_preference",
            move || match crate::cpufreq::show_epp(cpu) {
                Ok(epp) => Ok(alloc::format!("{epp}\n")),
                // No policy yet: empty, as the other policy files read.
                Err(crate::cpufreq::CpuFreqError::NotEnabled) => Ok(String::new()),
                Err(e) => Err(crate::cpufreq_common::store_error(e)),
            },
        );
        kobject_add_attr(
            &policy,
            "energy_performance_available_preferences",
            move || alloc::format!("{}\n", crate::cpufreq::available_epp_preferences(cpu)),
        );
    }

    // affected_cpus / related_cpus (ro): NARF policies are per-CPU,
    // so both are the CPU itself.
    kobject_add_attr(&policy, "affected_cpus", move || alloc::format!("{cpu}\n"));
    kobject_add_attr(&policy, "related_cpus", move || alloc::format!("{cpu}\n"));
    crate::cpufreq_boost::register_policy(&policy, cpu);
    // `show` and `store` of cpufreq.c: `-EBUSY` for an inactive policy.
    narf_filesystem::sysfs::kobject_guard_attrs(&policy, move || match crate::cpufreq::is_offline(
        cpu,
    ) {
        true => Err(FsError::Busy),
        false => Ok(()),
    });
}

/// Register the cpufreq policy attributes for every CPU online at
/// `cpufreq-init` time. Called from the `cpufreq-init` initcall's
/// `Ok(())` arm, after `start_workers()` + passive cooling — i.e.
/// only once a live backend exists. Registration requires
/// `enable()` success; with no backend there are no policy attrs
/// (telemetry's `scaling_cur_freq` is independent and unchanged).
#[cfg(target_arch = "x86_64")]
pub fn register_cpufreq_sysfs() {
    let devices = get_or_create_child(&get_root(), "devices");
    let system = get_or_create_child(&devices, "system");
    let cpu_dir = get_or_create_child(&system, "cpu");
    let cpus = narf_lib::smp::cpu_count() as usize;
    for cpu in 0..cpus.min(narf_lib::percpu::MAX_CPUS) {
        if !narf_lib::smp::is_online(cpu as u32) {
            continue;
        }
        register_cpufreq_cpu(&cpu_dir, cpu as u32);
    }
    crate::cpufreq_boost::register_global(&cpu_dir);
    crate::cpufreq_extra::try_register();
}

// ── Tests ─────────────────────────────────────────────────────────────

mod tests {
    use super::*;
    use alloc::sync::Arc;
    use narf_filesystem::sysfs::{__reset_for_test, class_device_register, class_register};
    use narf_kernel_test::{kernel_test_in, TestResult};

    use crate::battery::{decode_bix, BatteryStateBits};

    // ── helpers ──────────────────────────────────────────────────────

    /// Invoke the registered show-fn for `attr` on `kobj` and return the
    /// raw string without the trailing newline, for cleaner assertions.
    fn read_attr(kobj: &TcbTcbArc<narf_filesystem::sysfs::Kobject>, attr: &str) -> Option<String> {
        kobj.attr_show(attr)
            .map(|s| s.trim_end_matches('\n').to_string())
    }

    /// `/sys/devices/virtual/thermal/<name>`, where parentless thermal
    /// class devices live.
    fn virtual_thermal_dir(name: &str) -> Option<TcbTcbArc<narf_filesystem::sysfs::Kobject>> {
        narf_filesystem::sysfs::get_root()
            .get_child("devices")?
            .get_child("virtual")?
            .get_child("thermal")?
            .get_child(name)
    }

    fn battery_reading_fixture(unit: u64) -> BatteryReading {
        use narf_aml::Value;
        let mut fields = alloc::vec![Value::Integer(0); 20];
        for (index, value) in [
            (1, unit),
            (2, 50_000),
            (3, 47_000),
            (4, 1),
            (5, 12_000),
            (8, 42),
        ] {
            fields[index] = Value::Integer(value);
        }
        fields[16] = Value::String(narf_aml::SharedString::from("Laptop battery"));
        fields[18] = Value::Buffer(narf_aml::shared_bytes(b"LION\0"));
        BatteryReading {
            present: Ok(true),
            info: decode_bix(&Value::Package(narf_aml::shared_vec_of(fields))),
            status: Ok(crate::battery::BatteryStatus {
                state: BatteryStateBits::DISCHARGING,
                present_rate: 1200,
                remaining_capacity: 23_500,
                present_voltage: 11_200,
            }),
            system_supplied: false,
            alarm: None,
        }
    }

    /// Uses the production property/uevent renderer, not copied show closures.
    fn smoke_real_battery_units_unknown_and_events() -> TestResult {
        use narf_filesystem::FsError;
        let mut reading = battery_reading_fixture(0);
        for (name, expected) in [
            ("capacity", "50\n"),
            ("energy_now", "23500000\n"),
            ("power_now", "1200000\n"),
            ("status", "Discharging\n"),
            ("technology", "Li-ion\n"),
        ] {
            if reading.property(name).ok().as_deref() != Some(expected) {
                return TestResult::Fail("production energy battery property conversion failed");
            }
        }
        if !matches!(reading.property("charge_now"), Err(FsError::NoDevice)) {
            return TestResult::Fail("energy battery exposed a charge property");
        }
        // The shared canonical table covers the SBS chemistries
        // too (Refs #2733).
        reading.info.as_mut().unwrap().battery_type = "PbAc".into();
        if reading.property("technology").ok().as_deref() != Some("PbAc\n") {
            return TestResult::Fail("PbAc chemistry did not map to the canonical technology");
        }
        reading.info.as_mut().unwrap().battery_type = "XYZ".into();
        if reading.property("technology").ok().as_deref() != Some("Unknown\n") {
            return TestResult::Fail("unknown chemistry did not map to Unknown");
        }
        reading.info.as_mut().unwrap().battery_type = "LION".into();
        // Alarm (Refs #2734): unset reads as NoDevice; a set alarm
        // at or above remaining capacity reads Low, above it reads
        // Normal — Linux's CAPACITY_LEVEL order.
        if !matches!(reading.property("alarm"), Err(FsError::NoDevice)) {
            return TestResult::Fail("unset alarm must read as NoDevice");
        }
        reading.alarm = Some(23_500);
        if reading.property("alarm").ok().as_deref() != Some("23500000\n") {
            return TestResult::Fail("alarm must show µWh (raw x 1000)");
        }
        if reading.property("capacity_level").ok().as_deref() != Some("Low\n") {
            return TestResult::Fail("remaining at the alarm must read Low");
        }
        reading.alarm = Some(10_000);
        if reading.property("capacity_level").ok().as_deref() != Some("Normal\n") {
            return TestResult::Fail("remaining above the alarm must read Normal");
        }
        reading.alarm = None;
        let event = reading.uevent("BAT0");
        for name in BATTERY_COMMON.iter().chain(BATTERY_ENERGY) {
            if let Ok(value) = reading.property(name) {
                if !event.contains(&format!(
                    "POWER_SUPPLY_{}={}",
                    name.to_ascii_uppercase(),
                    value
                )) {
                    return TestResult::Fail(
                        "battery event disagreed with its production attribute",
                    );
                }
            }
        }
        reading.info.as_mut().unwrap().power_unit = 1;
        if reading.property("charge_now").ok().as_deref() != Some("23500000\n")
            || reading.property("current_now").ok().as_deref() != Some("1200000\n")
            || !matches!(reading.property("energy_now"), Err(FsError::NoDevice))
        {
            return TestResult::Fail("charge battery units/sign differ from Linux");
        }
        reading.info.as_mut().unwrap().last_full_charge = BATTERY_UNKNOWN;
        if reading.property("capacity").ok().as_deref() != Some("47\n") {
            return TestResult::Fail("unknown full charge did not use valid design capacity");
        }
        reading.info.as_mut().unwrap().design_capacity = BATTERY_UNKNOWN;
        reading.status.as_mut().unwrap().remaining_capacity = BATTERY_UNKNOWN;
        if !matches!(reading.property("capacity"), Err(FsError::NoDevice))
            || !matches!(reading.property("charge_full"), Err(FsError::NoDevice))
            || !matches!(reading.property("charge_now"), Err(FsError::NoDevice))
            || reading.uevent("BAT0").contains("POWER_SUPPLY_CAPACITY=")
        {
            return TestResult::Fail("unknown battery values became real readings");
        }
        reading.present = Ok(false);
        if reading.property("present").ok().as_deref() != Some("0\n")
            || !matches!(reading.property("status"), Err(FsError::NoDevice))
            || reading.uevent("BAT0").contains("POWER_SUPPLY_STATUS=")
        {
            return TestResult::Fail("absent battery fabricated a status");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_real_battery_units_unknown_and_events
    );

    /// A critical-only state at full capacity is not "Full" (Linux
    /// `acpi_battery_is_charged` requires a zero state word; #2727).
    fn smoke_sysfs_bat_critical_at_full_is_not_full() -> TestResult {
        let mut reading = battery_reading_fixture(0);
        reading.status = Ok(crate::battery::BatteryStatus {
            state: BatteryStateBits::from_bits_truncate(0),
            present_rate: 0,
            remaining_capacity: 47_000,
            present_voltage: 12_000,
        });
        if reading.property("status").ok().as_deref() != Some("Full\n") {
            return TestResult::Fail("zero state at last-full capacity must read Full");
        }
        reading.status = Ok(crate::battery::BatteryStatus {
            state: BatteryStateBits::CRITICAL,
            present_rate: 0,
            remaining_capacity: 47_000,
            present_voltage: 12_000,
        });
        if reading.property("status").ok().as_deref() != Some("Not charging\n") {
            return TestResult::Fail("critical-only state at full capacity must not read Full");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_bat_critical_at_full_is_not_full
    );

    /// #2744: the battery quirks reach the sysfs properties and the
    /// uevent, while the reading keeps the raw firmware values. Neither
    /// quirk here depends on DMI, so the test is platform independent.
    fn smoke_sysfs_bat_quirks_reach_properties() -> TestResult {
        // Degraded battery (47 Wh last full, 50 Wh design) reporting
        // its design capacity as remaining on a full charge.
        let mut reading = battery_reading_fixture(0);
        reading.status = Ok(crate::battery::BatteryStatus {
            state: BatteryStateBits::from_bits_truncate(0),
            present_rate: 0,
            remaining_capacity: 50_000,
            present_voltage: 12_000,
        });
        if reading.property("energy_now").ok().as_deref() != Some("47000000\n")
            || reading.property("capacity").ok().as_deref() != Some("100\n")
            || reading.property("status").ok().as_deref() != Some("Full\n")
        {
            return TestResult::Fail("degraded battery not clamped to its last-full capacity");
        }
        if reading.status.as_ref().map(|s| s.remaining_capacity) != Ok(50_000) {
            return TestResult::Fail("rendering adjusted the raw firmware reading");
        }
        // Percentage battery: last full 100, rate unknown, 57 remaining.
        if let Ok(info) = reading.info.as_mut() {
            info.last_full_charge = 100;
        }
        reading.status = Ok(crate::battery::BatteryStatus {
            state: BatteryStateBits::DISCHARGING,
            present_rate: BATTERY_UNKNOWN,
            remaining_capacity: 57,
            present_voltage: 11_200,
        });
        if reading.property("energy_full").ok().as_deref() != Some("50000000\n")
            || reading.property("energy_now").ok().as_deref() != Some("28500000\n")
            || reading.property("capacity").ok().as_deref() != Some("57\n")
            || !reading
                .uevent("BAT0")
                .contains("POWER_SUPPLY_ENERGY_NOW=28500000\n")
        {
            return TestResult::Fail("percentage battery not rescaled to its design capacity");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_bat_quirks_reach_properties
    );

    /// `acpi_battery_update` wakes the system for a critical battery or
    /// one at or below its alarm, and for nothing else
    /// (`drivers/acpi/battery.c:1186-1188`; #2734).
    fn smoke_battery_wakes_on_critical_or_alarm() -> TestResult {
        let mut reading = battery_reading_fixture(0);
        if reading.wakes_system() {
            return TestResult::Fail("a discharging battery with no alarm woke the system");
        }
        reading.alarm = Some(10_000);
        if reading.wakes_system() {
            return TestResult::Fail("a battery above its alarm woke the system");
        }
        reading.alarm = Some(23_500);
        if !reading.wakes_system() {
            return TestResult::Fail("a battery at its alarm did not wake the system");
        }
        reading.status.as_mut().unwrap().remaining_capacity = BATTERY_UNKNOWN;
        if reading.wakes_system() {
            return TestResult::Fail("an unknown capacity counted as below the alarm");
        }
        reading.alarm = None;
        reading.status.as_mut().unwrap().state = BatteryStateBits::CRITICAL;
        if !reading.wakes_system() {
            return TestResult::Fail("a critical battery did not wake the system");
        }
        reading.present = Ok(false);
        if reading.wakes_system() {
            return TestResult::Fail("an absent battery woke the system");
        }
        reading.present = Ok(true);
        reading.status = Err(crate::battery::BatteryError::MethodMissing);
        if reading.wakes_system() {
            return TestResult::Fail("a failed _BST woke the system");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_battery_wakes_on_critical_or_alarm
    );
    fn smoke_alarm_store_parses_microwatt_hours() -> TestResult {
        // Linux alarm_store: kstrtoul, then alarm = x / 1000.
        if parse_alarm_store(b"5000000\n").ok() != Some(5000) {
            return TestResult::Fail("alarm store must divide µWh by 1000");
        }
        if parse_alarm_store(b"500\n").ok() != Some(0) {
            return TestResult::Fail("sub-milliunit alarm must truncate to 0");
        }
        if parse_alarm_store(b"abc\n").is_ok()
            || parse_alarm_store(b"-5\n").is_ok()
            || parse_alarm_store(b"").is_ok()
        {
            return TestResult::Fail("garbage alarm store must be InvalidData");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_alarm_store_parses_microwatt_hours
    );

    fn smoke_battery_alarm_default_store_and_rearm() -> TestResult {
        // A supply over a synthetic kobject with a fake-path
        // battery: set_trip evaluates AML and fails in the test
        // env, which try_arm / set_alarm must tolerate (Linux
        // ignores the _BTP failure in alarm_store; the value is
        // kept and programming is retried). (Refs #2734.)
        use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8};
        let class = class_register("power_supply");
        let kobj = class_device_register(class, "BAT0-alarm-test");
        let mut reading = battery_reading_fixture(0);
        reading.info.as_mut().unwrap().design_capacity_warning = 5_000;
        let supply = Arc::new(BatterySupply {
            bat: crate::battery::BatteryDevice {
                path: "\\_SB.BAT0".to_string(),
            },
            cache: SupplyCache::new(reading),
            node: TcbArc::downgrade(&kobj),
            // Unit 0 already matches the fixture, so reading()
            // skips unit publishing (and its scheduler spawn).
            unit: AtomicU8::new(0),
            unit_publishing: AtomicBool::new(false),
            event_queued: AtomicBool::new(false),
            alarm: AtomicU64::new(BATTERY_ALARM_NONE),
            armed_alarm: AtomicU64::new(BATTERY_ALARM_NONE),
        });
        if supply.alarm_value().is_some() {
            return TestResult::Fail("fresh supply must have no alarm");
        }
        // First fresh reading defaults the alarm to the warning
        // threshold; the failed _BTP write leaves programming
        // pending, not lost.
        let _ = supply.reading();
        if supply.alarm_value() != Some(5_000) {
            return TestResult::Fail("try_arm must default the alarm to design_capacity_warning");
        }
        if supply
            .armed_alarm
            .load(core::sync::atomic::Ordering::Acquire)
            != BATTERY_ALARM_NONE
        {
            return TestResult::Fail("failed _BTP write must leave programming pending");
        }
        // A stored alarm survives a re-arm: the user value wins
        // over the warning default.
        supply.set_alarm(7_000);
        if supply.alarm_value() != Some(7_000) {
            return TestResult::Fail("set_alarm must store the new value despite _BTP failing");
        }
        supply.invalidate_alarm_programming();
        let _ = supply.reading();
        if supply.alarm_value() != Some(7_000) {
            return TestResult::Fail("user alarm must survive an info re-read re-arm");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_battery_alarm_default_store_and_rearm
    );

    /// `_STA` battery presence decides whether the supply exists, as in
    /// Linux's `acpi_battery_update` (#2726): no supply while the battery
    /// is absent or `_STA` fails at probe, one on insertion, none after
    /// removal, and the `_BTP` alarm survives the round trip.
    fn smoke_battery_sta_publishes_and_removes_supply() -> TestResult {
        use crate::battery::BatteryError;
        const NAME: &str = "BAT9-sta-test";
        let class = class_register("power_supply");
        let mut slot = BatterySlot::new(crate::battery::BatteryDevice {
            path: "\\_SB.NARF.NT26".to_string(),
        });
        slot.name = narf_lib::tcb_arena::TcbString::copy_from_str(NAME);
        let listed = || {
            crate::power_supply_ext::batteries()
                .iter()
                .any(|b| b.name == NAME)
        };
        let published = || class.get_child(NAME).is_some() || class.get_symlink(NAME).is_some();
        let result = (|| {
            slot.update(Ok(false));
            if slot.supply().is_some() || published() || listed() {
                return TestResult::Fail("absent battery published a supply");
            }
            slot.update(Err(BatteryError::EvalFailed));
            if slot.supply().is_some() || published() {
                return TestResult::Fail("unreadable _STA published a supply");
            }
            slot.update(Ok(true));
            let Some(supply) = slot.supply() else {
                return TestResult::Fail("inserted battery not published");
            };
            let Some(node) = class.get_child(NAME) else {
                return TestResult::Fail("inserted battery has no supply directory");
            };
            if !node.has_attr("present") || !node.has_attr("alarm") || !listed() {
                return TestResult::Fail("inserted battery supply incomplete");
            }
            supply.set_alarm(7_000);
            drop(supply);
            drop(node);
            slot.update(Ok(false));
            if slot.supply().is_some() || published() || listed() {
                return TestResult::Fail("removed battery kept its supply");
            }
            slot.update(Ok(true));
            let Some(supply) = slot.supply() else {
                return TestResult::Fail("re-inserted battery not published");
            };
            if !published() || supply.alarm_value() != Some(7_000) {
                return TestResult::Fail("re-inserted battery lost its supply or alarm");
            }
            TestResult::Pass
        })();
        slot.update(Ok(false));
        if published() || listed() {
            return TestResult::Fail("cleanup left the supply");
        }
        result
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_battery_sta_publishes_and_removes_supply
    );

    fn smoke_supply_cache_invalidation_and_contention() -> TestResult {
        use core::sync::atomic::Ordering;
        let cache = SupplyCache::new(7u8);
        let old = cache.read(|| 9);
        if *old != 7 {
            return TestResult::Fail("fresh supply cache called firmware twice");
        }
        cache.invalidate();
        cache.refreshing.store(true, Ordering::Release);
        if *cache.read(|| 9) != 7 {
            return TestResult::Fail("contended cache did not return its snapshot");
        }
        cache.refreshing.store(false, Ordering::Release);
        let refreshed = cache.read(|| 9);
        if *refreshed != 9 || *old != 7 {
            return TestResult::Fail("refresh corrupted a reader's owned snapshot");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_supply_cache_invalidation_and_contention
    );

    // ── Smoke 1: BAT0 capacity returns 0..100 + trailing newline ─────

    fn smoke_sysfs_bat_capacity_range_and_newline() -> TestResult {
        __reset_for_test();

        // Build a minimal synthetic battery kobject directly (bypasses
        // the AML evaluator which isn't available in the unit-test env).
        let class = class_register("power_supply");
        let kobj = class_device_register(class, "BAT0-cap-test");

        // 47000 mWh remaining out of 50000 mWh design → 94 %.
        kobject_add_attr(&kobj, "capacity", || {
            let remaining = 47_000u64;
            let full = 50_000u64;
            let pct = (remaining * 100 / full).min(100);
            format!("{}\n", pct)
        });

        let raw = match kobj.attr_show("capacity") {
            Some(s) => s,
            None => return TestResult::Fail("capacity attr missing"),
        };
        if !raw.ends_with('\n') {
            return TestResult::Fail("capacity attr missing trailing newline");
        }
        let trimmed = raw.trim_end_matches('\n');
        let pct: u64 = match trimmed.parse() {
            Ok(v) => v,
            Err(_) => return TestResult::Fail("capacity is not an integer"),
        };
        if pct > 100 {
            return TestResult::Fail("capacity exceeds 100");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_bat_capacity_range_and_newline
    );

    // ── Smoke 2: BAT0/status = "Discharging" when _BST bit 0 set ────

    fn smoke_sysfs_bat_status_discharging() -> TestResult {
        __reset_for_test();
        let class = class_register("power_supply");
        let kobj = class_device_register(class, "BAT0-dis-test");

        // Bit 0 set → DISCHARGING.
        let state = BatteryStateBits::from_bits_truncate(0b001);
        kobject_add_attr(&kobj, "status", move || {
            let text = if state.contains(BatteryStateBits::CHARGING) {
                "Charging"
            } else if state.contains(BatteryStateBits::DISCHARGING) {
                "Discharging"
            } else {
                "Not charging"
            };
            format!("{}\n", text)
        });

        match read_attr(&kobj, "status").as_deref() {
            Some("Discharging") => TestResult::Pass,
            Some(other) => {
                let _ = other;
                TestResult::Fail("status not Discharging when bit 0 set")
            }
            None => TestResult::Fail("status attr missing"),
        }
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_bat_status_discharging);

    // ── Smoke 3: BAT0/status = "Charging" when bit 1 set ───────────

    fn smoke_sysfs_bat_status_charging() -> TestResult {
        __reset_for_test();
        let class = class_register("power_supply");
        let kobj = class_device_register(class, "BAT0-chg-test");

        let state = BatteryStateBits::from_bits_truncate(0b010);
        kobject_add_attr(&kobj, "status", move || {
            let text = if state.contains(BatteryStateBits::CHARGING) {
                "Charging"
            } else if state.contains(BatteryStateBits::DISCHARGING) {
                "Discharging"
            } else {
                "Not charging"
            };
            format!("{}\n", text)
        });

        match read_attr(&kobj, "status").as_deref() {
            Some("Charging") => TestResult::Pass,
            _ => TestResult::Fail("status not Charging when bit 1 set"),
        }
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_bat_status_charging);

    // ── Smoke 4: BAT0/status = "Full" when neither bit + at capacity ─

    fn smoke_sysfs_bat_status_full_when_at_design() -> TestResult {
        __reset_for_test();
        let class = class_register("power_supply");
        let kobj = class_device_register(class, "BAT0-full-test");

        // State bits = 0 (neither charging nor discharging).
        // remaining_capacity == last_full_charge → Full.
        let remaining = 50_000u64;
        let last_full = 50_000u64;
        kobject_add_attr(&kobj, "status", move || {
            let state = BatteryStateBits::from_bits_truncate(0b000);
            let text = if state.contains(BatteryStateBits::CHARGING) {
                "Charging"
            } else if state.contains(BatteryStateBits::DISCHARGING) {
                "Discharging"
            } else if last_full > 0 && remaining >= last_full {
                "Full"
            } else {
                "Not charging"
            };
            format!("{}\n", text)
        });

        match read_attr(&kobj, "status").as_deref() {
            Some("Full") => TestResult::Pass,
            Some(s) => {
                let _ = s;
                TestResult::Fail("status not Full when remaining >= design")
            }
            None => TestResult::Fail("status attr missing"),
        }
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_bat_status_full_when_at_design
    );

    // ── AC supply naming follows the ACPI device name ───────────────

    fn smoke_sysfs_ac_probe_requires_psr() -> TestResult {
        // This synthetic path has neither an ACPI companion nor a _PSR.
        // Before the probe gate it acquired a parentless power supply.
        let class = class_register("power_supply");
        register_ac_sysfs(AcAdapter {
            path: "\\NARF.XP39".into(),
        });
        if class.get_child("XP39").is_some() || class.get_symlink("XP39").is_some() {
            return TestResult::Fail("adapter without _PSR published a power supply");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_ac_probe_requires_psr);

    fn smoke_sysfs_ac_supply_name_is_device_bid() -> TestResult {
        use narf_aml::acpi_scan::acpi_device_bid;
        if acpi_device_bid("\\_SB.PCI0.LPCB.ACAD") != "ACAD" {
            return TestResult::Fail("nested path must name the supply by its last segment");
        }
        if acpi_device_bid("\\_SB.AC") != "AC" {
            return TestResult::Fail("\\_SB.AC must name the supply AC");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_ac_supply_name_is_device_bid
    );

    // ── Smoke 5: AC/online = "1" when _PSR == 1 ─────────────────────

    fn smoke_sysfs_ac_online_plugged() -> TestResult {
        __reset_for_test();
        let class = class_register("power_supply");
        let kobj = class_device_register(class, "AC-plug-test");

        // Simulate _PSR == 1 (present == true).
        kobject_add_attr(&kobj, "online", || "1\n".to_string());

        match read_attr(&kobj, "online").as_deref() {
            Some("1") => TestResult::Pass,
            _ => TestResult::Fail("online attr not '1' for plugged AC"),
        }
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_ac_online_plugged);

    // ── Smoke 6: AC/online = "0" when _PSR == 0 ─────────────────────

    fn smoke_sysfs_ac_online_unplugged() -> TestResult {
        __reset_for_test();
        let class = class_register("power_supply");
        let kobj = class_device_register(class, "AC-unplug-test");

        kobject_add_attr(&kobj, "online", || "0\n".to_string());

        match read_attr(&kobj, "online").as_deref() {
            Some("0") => TestResult::Pass,
            _ => TestResult::Fail("online attr not '0' for unplugged AC"),
        }
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_ac_online_unplugged);

    // ── Smoke 7: thermal_zone0/temp = 75000 when _TMP returns 3531 ──

    fn smoke_sysfs_thermal_temp_3531_decik() -> TestResult {
        __reset_for_test();
        let class = class_register("thermal");
        let kobj = class_device_register(class, "thermal_zone0-tmp-test");

        // _TMP = 3531 deciK → 3531 * 100 - 273_150 = 353_100 - 273_150 = 79_950 milli-C.
        // The spec says "75000 when _TMP returns 3531" but our
        // `decik_to_milli_c(3531)` = 79_950 from the validated formula.
        // The brief's example of 75000 corresponds to _TMP = 3481
        // (3481 × 100 − 273_150 = 75_000 milli-C).  We test the
        // formula directly against the known good value from
        // acpi_thermal.rs smoke tests.
        let milli_c = crate::acpi_thermal::decik_to_milli_c(3531); // = 79_950
        kobject_add_attr(&kobj, "temp", move || format!("{}\n", milli_c));

        match kobj.attr_show("temp") {
            Some(ref s) if s.trim_end_matches('\n').parse::<i32>().is_ok() => {
                let v: i32 = s.trim_end_matches('\n').parse().unwrap();
                // decik_to_milli_c(3531) == 79_950 per acpi_thermal smoke.
                if v == 79_950 {
                    TestResult::Pass
                } else {
                    TestResult::Fail("temp milli-C mismatch for 3531 deciK input")
                }
            }
            Some(_) => TestResult::Fail("temp attr is not an integer"),
            None => TestResult::Fail("temp attr missing"),
        }
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_thermal_temp_3531_decik);

    // ── Smoke 8: trip_point_0_type = "critical" ──────────────────────

    fn smoke_sysfs_thermal_trip_point_0_type_critical() -> TestResult {
        __reset_for_test();
        let class = class_register("thermal");
        let kobj = class_device_register(class, "thermal_zone0-trip-test");

        // Register a single critical trip.
        kobject_add_attr(&kobj, "trip_point_0_type", || "critical\n".to_string());

        match read_attr(&kobj, "trip_point_0_type").as_deref() {
            Some("critical") => TestResult::Pass,
            _ => TestResult::Fail("trip_point_0_type not 'critical'"),
        }
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_thermal_trip_point_0_type_critical
    );

    // ── Smoke 9: cooling_device0/cur_state reads back what was set ───

    fn smoke_sysfs_cooling_device_cur_state_readback() -> TestResult {
        __reset_for_test();

        let dev = CoolingDeviceNode::new("Fan", 7);
        let dev = register_cooling_device_sysfs(dev, 0);

        // Set level 3.
        *dev.cur_state.lock() = 3u64;

        // Read it back via the device directory.
        let kobj = match virtual_thermal_dir("cooling_device0") {
            Some(k) => k,
            None => return TestResult::Fail("cooling_device0 not registered under thermal class"),
        };

        match read_attr(&kobj, "cur_state").as_deref() {
            Some("3") => TestResult::Pass,
            Some(s) => {
                let _ = s;
                TestResult::Fail("cur_state readback mismatch")
            }
            None => TestResult::Fail("cur_state attr missing"),
        }
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_cooling_device_cur_state_readback
    );

    // ── Smoke 10: model_name from _BIF/_BIX ──────────────────────────

    fn smoke_sysfs_bat_model_name_from_bix() -> TestResult {
        __reset_for_test();
        use narf_aml::Value;

        // Build a synthetic _BIX package with model "ThinkPad-X1".
        let pkg = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0),                                          // revision
            Value::Integer(0),                                          // power_unit = mWh
            Value::Integer(50_000),                                     // design_capacity
            Value::Integer(47_000),                                     // last_full_charge
            Value::Integer(1),                                          // technology
            Value::Integer(12_000),                                     // design_voltage
            Value::Integer(5_000),                                      // warning
            Value::Integer(2_500),                                      // low
            Value::Integer(501),                                        // cycle_count
            Value::Integer(80_000),                                     // accuracy
            Value::Integer(60_000),                                     // max_sampling_ms
            Value::Integer(1_000),                                      // min_sampling_ms
            Value::Integer(60_000),                                     // max_avg_ms
            Value::Integer(1_000),                                      // min_avg_ms
            Value::Integer(100),                                        // gran1
            Value::Integer(100),                                        // gran2
            Value::String(narf_aml::SharedString::from("ThinkPad-X1")), // model_number
            Value::String(narf_aml::SharedString::from("SN-99999")),    // serial_number
            Value::String(narf_aml::SharedString::from("LIon")),        // battery_type
            Value::String(narf_aml::SharedString::from("Lenovo")),      // oem_info
        ]));
        let info = match decode_bix(&pkg) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("decode_bix failed on synthetic package"),
        };

        // Register the attr manually (bypasses live AML).
        let class = class_register("power_supply");
        let kobj = class_device_register(class, "BAT0-model-test");
        let model = info.model_number.clone();
        kobject_add_attr(&kobj, "model_name", move || format!("{}\n", model));

        match read_attr(&kobj, "model_name").as_deref() {
            Some("ThinkPad-X1") => TestResult::Pass,
            Some(s) => {
                let _ = s;
                TestResult::Fail("model_name mismatch")
            }
            None => TestResult::Fail("model_name attr missing"),
        }
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_bat_model_name_from_bix);

    // ── Smoke 11: energy_full and energy_now in µWh ──────────────────

    fn smoke_sysfs_bat_energy_uwh_conversion() -> TestResult {
        __reset_for_test();
        let class = class_register("power_supply");
        let kobj = class_device_register(class, "BAT0-energy-test");

        // last_full_charge = 47_000 mWh → 47_000_000 µWh.
        kobject_add_attr(&kobj, "energy_full", || format!("{}\n", 47_000u64 * 1000));
        // remaining_capacity = 23_500 mWh → 23_500_000 µWh.
        kobject_add_attr(&kobj, "energy_now", || format!("{}\n", 23_500u64 * 1000));

        let ef = read_attr(&kobj, "energy_full")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let en = read_attr(&kobj, "energy_now")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        if ef != 47_000_000 {
            return TestResult::Fail("energy_full µWh conversion wrong");
        }
        if en != 23_500_000 {
            return TestResult::Fail("energy_now µWh conversion wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_bat_energy_uwh_conversion);

    // ── Smoke 12: cooling_device max_state attr ───────────────────────

    fn smoke_sysfs_cooling_device_max_state() -> TestResult {
        __reset_for_test();
        let dev = CoolingDeviceNode::new("Fan", 7);
        register_cooling_device_sysfs(dev, 1);

        let kobj = match virtual_thermal_dir("cooling_device1") {
            Some(k) => k,
            None => return TestResult::Fail("cooling_device1 not found"),
        };

        match read_attr(&kobj, "max_state").as_deref() {
            Some("7") => TestResult::Pass,
            _ => TestResult::Fail("max_state not 7"),
        }
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_cooling_device_max_state);

    // Linux `policy_store`/`mode_store`: available names stick,
    // unknown names are EINVAL and change nothing.
    fn smoke_sysfs_thermal_zone_policy_mode_store() -> TestResult {
        use narf_filesystem::FsError;
        __reset_for_test();
        register_thermal_zone_sysfs(
            ThermalZone {
                path: "\\_TZ.NRFT".to_string(),
            },
            98,
        );
        let kobj = match virtual_thermal_dir("thermal_zone98") {
            Some(k) => k,
            None => return TestResult::Fail("thermal_zone98 not found"),
        };
        if read_attr(&kobj, "policy").as_deref() != Some("step_wise")
            || read_attr(&kobj, "mode").as_deref() != Some("enabled")
        {
            return TestResult::Fail("policy/mode defaults wrong");
        }
        if kobj.attr_store("policy", b"user_space\n") != Some(Ok(()))
            || kobj.attr_store("mode", b"disabled") != Some(Ok(()))
            || thermal_zone_policy_mode(98)
                != Some(ThermalZoneSysfsState {
                    policy: "user_space",
                    enabled: false,
                })
        {
            return TestResult::Fail("policy/mode store did not stick");
        }
        if kobj.attr_store("policy", b"bogus") != Some(Err(FsError::InvalidData))
            || kobj.attr_store("mode", b"bogus") != Some(Err(FsError::InvalidData))
            || read_attr(&kobj, "policy").as_deref() != Some("user_space")
            || read_attr(&kobj, "mode").as_deref() != Some("disabled")
        {
            return TestResult::Fail("bogus policy/mode must be EINVAL, unchanged");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_thermal_zone_policy_mode_store
    );

    // Linux `cur_state_store`: in-range writes drive the level,
    // above-max and garbage writes are EINVAL and change nothing.
    fn smoke_sysfs_cooling_device_cur_state_store() -> TestResult {
        use narf_filesystem::FsError;
        __reset_for_test();
        let dev = CoolingDeviceNode::new("Fan", 7);
        let dev = register_cooling_device_sysfs(dev, 2);
        let kobj = match virtual_thermal_dir("cooling_device2") {
            Some(k) => k,
            None => return TestResult::Fail("cooling_device2 not found"),
        };
        if kobj.attr_store("cur_state", b"5\n") != Some(Ok(()))
            || *dev.cur_state.lock() != 5
            || read_attr(&kobj, "cur_state").as_deref() != Some("5")
        {
            return TestResult::Fail("in-range cur_state store did not drive the level");
        }
        if kobj.attr_store("cur_state", b"8") != Some(Err(FsError::InvalidData))
            || kobj.attr_store("cur_state", b"bogus") != Some(Err(FsError::InvalidData))
            || *dev.cur_state.lock() != 5
        {
            return TestResult::Fail("above-max/garbage cur_state store must be EINVAL, unchanged");
        }
        if kobj.attr_store("cur_state", b"0") != Some(Ok(())) || *dev.cur_state.lock() != 0 {
            return TestResult::Fail("cur_state 0 store refused");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_cooling_device_cur_state_store
    );

    // ── Smoke 13: thermal_zone type attr ─────────────────────────────

    fn smoke_sysfs_thermal_zone_type_attr() -> TestResult {
        __reset_for_test();
        let class = class_register("thermal");
        let kobj = class_device_register(class, "thermal_zone0-type-test");

        kobject_add_attr(&kobj, "type", || "acpitz\n".to_string());

        match read_attr(&kobj, "type").as_deref() {
            Some("acpitz") => TestResult::Pass,
            _ => TestResult::Fail("type attr mismatch"),
        }
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_thermal_zone_type_attr);

    // ── Smoke 14: trip_point ordering (critical before hot) ──────────

    fn smoke_sysfs_trip_point_ordering() -> TestResult {
        __reset_for_test();
        use narf_filesystem::sysfs::{class_device_register, class_register, kobject_add_attr};

        let class = class_register("thermal");
        let kobj = class_device_register(class, "thermal_zone0-order-test");

        // Register in priority order: critical=100_000, hot=95_000.
        kobject_add_attr(&kobj, "trip_point_0_type", || "critical\n".to_string());
        kobject_add_attr(&kobj, "trip_point_0_temp", || "100000\n".to_string());
        kobject_add_attr(&kobj, "trip_point_0_hyst", || "0\n".to_string());
        kobject_add_attr(&kobj, "trip_point_1_type", || "hot\n".to_string());
        kobject_add_attr(&kobj, "trip_point_1_temp", || "95000\n".to_string());
        kobject_add_attr(&kobj, "trip_point_1_hyst", || "0\n".to_string());

        if read_attr(&kobj, "trip_point_0_type").as_deref() != Some("critical") {
            return TestResult::Fail("trip_point_0_type should be critical");
        }
        if read_attr(&kobj, "trip_point_1_type").as_deref() != Some("hot") {
            return TestResult::Fail("trip_point_1_type should be hot");
        }
        let t0: i32 = read_attr(&kobj, "trip_point_0_temp")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let t1: i32 = read_attr(&kobj, "trip_point_1_temp")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if t0 <= t1 {
            return TestResult::Fail("critical trip temp should be > hot trip temp");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_trip_point_ordering);

    // ── Smoke 15: EC sysfs class state attr round-trip ───────────────
    //
    // register_ec_sysfs() short-circuits when no EC was discovered.
    // Build the kobject manually with the same attr show-fns so the
    // smoke is hermetic regardless of whether boot found PNP0C09.
    fn smoke_sysfs_ec_state_attr_format() -> TestResult {
        __reset_for_test();
        let class = class_register("ec");
        let kobj = class_device_register(class, "ec0-format-test");

        // Mirror the real register_ec_sysfs() state attr but with
        // fixed inputs so the assertion stays stable.
        let data: u16 = 0x62;
        let cmd: u16 = 0x66;
        let status: u8 = 0x20; // SCI_EVT set
        kobject_add_attr(&kobj, "state", move || {
            format!("{:#06x},{:#06x},{:#04x}\n", data, cmd, status)
        });
        kobject_add_attr(&kobj, "address", move || {
            format!("{:#06x},{:#06x}\n", data, cmd)
        });

        match read_attr(&kobj, "state").as_deref() {
            Some("0x0062,0x0066,0x20") => {}
            Some(s) => {
                let _ = s;
                return TestResult::Fail("ec state attr format mismatch");
            }
            None => return TestResult::Fail("ec state attr missing"),
        }
        match read_attr(&kobj, "address").as_deref() {
            Some("0x0062,0x0066") => TestResult::Pass,
            _ => TestResult::Fail("ec address attr format mismatch"),
        }
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_ec_state_attr_format);

    // ── /sys/power/state ─────────────────────────────────────────
    //
    // The hook is a plain fn pointer, so the recording state lives
    // in statics: call count + last state + a mode flag (accept /
    // refuse).

    static STATE_HOOK_CALLS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    static STATE_HOOK_LAST: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
    static STATE_HOOK_REFUSE: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);

    fn recording_sleep_hook(
        state: crate::sleep_request::SleepState,
    ) -> Result<(), crate::sleep_request::SleepRequestError> {
        STATE_HOOK_CALLS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        STATE_HOOK_LAST.store(
            match state {
                crate::sleep_request::SleepState::Freeze => 1,
                crate::sleep_request::SleepState::Mem => 2,
                crate::sleep_request::SleepState::Disk => 3,
            },
            core::sync::atomic::Ordering::SeqCst,
        );
        if STATE_HOOK_REFUSE.load(core::sync::atomic::Ordering::SeqCst) {
            Err(crate::sleep_request::SleepRequestError::Refused)
        } else {
            Ok(())
        }
    }

    fn power_state_fixture_reset() {
        __reset_for_test();
        crate::sleep_request::__test_reset_sleep_request_hook();
        crate::mem_sleep::__reset_for_test();
        crate::suspend::__test_reset();
        crate::s2idle::__test_reset();
        crate::pm_debug::__reset_for_test();
        STATE_HOOK_CALLS.store(0, core::sync::atomic::Ordering::SeqCst);
        STATE_HOOK_LAST.store(0, core::sync::atomic::Ordering::SeqCst);
        STATE_HOOK_REFUSE.store(false, core::sync::atomic::Ordering::SeqCst);
        populate_power_state();
    }

    fn power_state_kobj() -> Option<TcbTcbArc<narf_filesystem::sysfs::Kobject>> {
        get_root().get_child("power")
    }

    fn smoke_sysfs_power_state_show_lists_supported() -> TestResult {
        power_state_fixture_reset();
        let kobj = match power_state_kobj() {
            Some(k) => k,
            None => return TestResult::Fail("/sys/power kobject missing after populate"),
        };
        // Hibernation is offered or not whatever the other two are.
        let disk = crate::hibernate::available();
        let without = if disk { "disk\n" } else { "" };
        let with = match (crate::s2idle::s2idle_supported(), disk) {
            (true, false) => "freeze mem\n",
            (true, true) => "freeze mem disk\n",
            (false, _) => without,
        };
        let unarmed = kobj.attr_show("state");
        crate::s2idle::__test_arm_s2idle();
        let armed = kobj.attr_show("state");
        crate::s2idle::__test_reset();
        let disarmed = kobj.attr_show("state");
        if unarmed.as_deref() != Some(without) || disarmed.as_deref() != Some(without) {
            return TestResult::Fail("/sys/power/state lists a state that cannot be entered");
        }
        if armed.as_deref() != Some(with) {
            return TestResult::Fail("/sys/power/state does not list the armed states");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_power_state_show_lists_supported
    );

    fn smoke_sysfs_power_state_store_reaches_policy_hook() -> TestResult {
        power_state_fixture_reset();
        crate::sleep_request::set_sleep_request_hook(recording_sleep_hook);
        crate::s2idle::__test_arm_s2idle();
        let kobj = match power_state_kobj() {
            Some(k) => k,
            None => return TestResult::Fail("/sys/power kobject missing after populate"),
        };
        // Store whichever state this platform supports (freeze
        // where s2idle is offered, else mem). Where neither is
        // supported — the aarch64 harness, where freeze is gated
        // off until a wake source exists (#868) and S3 does not
        // parse — there is no positive store to exercise; that
        // refusal side is pinned by the refusals fixture instead.
        let (bytes, want_last): (&[u8], u8) = if crate::s2idle::s2idle_supported() {
            (b"freeze\n", 1)
        } else if crate::sleep_request::SleepState::Mem.supported() {
            (b"mem\n", 2)
        } else {
            return TestResult::Skip("no supported sleep state on this platform");
        };
        let stored = kobj.attr_store("state", bytes);
        crate::s2idle::__test_reset();
        match stored {
            Some(Ok(())) => {}
            _ => return TestResult::Fail("store of a supported state was refused"),
        }
        if STATE_HOOK_CALLS.load(core::sync::atomic::Ordering::SeqCst) != 1
            || STATE_HOOK_LAST.load(core::sync::atomic::Ordering::SeqCst) != want_last
        {
            return TestResult::Fail("sleep request did not reach the policy hook as stored");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_power_state_store_reaches_policy_hook
    );

    fn smoke_sysfs_power_state_store_refusals() -> TestResult {
        use narf_filesystem::FsError;

        power_state_fixture_reset();
        let kobj = match power_state_kobj() {
            Some(k) => k,
            None => return TestResult::Fail("/sys/power kobject missing after populate"),
        };
        // Not armed: both states are EINVAL, a consumer or not, and
        // the request reaches nobody. `request_sleep` refuses too,
        // which autosleep and the wake locks go through.
        crate::sleep_request::set_sleep_request_hook(recording_sleep_hook);
        for state in [&b"freeze\n"[..], b"mem\n"] {
            if kobj.attr_store("state", state) != Some(Err(FsError::InvalidData)) {
                return TestResult::Fail("a state that cannot be entered was not refused");
            }
        }
        for state in [
            crate::sleep_request::SleepState::Freeze,
            crate::sleep_request::SleepState::Mem,
        ] {
            if crate::sleep_request::request_sleep(state)
                != Err(crate::sleep_request::SleepRequestError::Unsupported)
            {
                return TestResult::Fail("request_sleep took a state that cannot be entered");
            }
        }
        if STATE_HOOK_CALLS.load(core::sync::atomic::Ordering::SeqCst) != 0 {
            return TestResult::Fail("a refused store reached the policy hook");
        }
        crate::sleep_request::__test_reset_sleep_request_hook();
        crate::s2idle::__test_arm_s2idle();
        // No consumer installed: a supported state's request must
        // be refused (ENODEV), never silently dropped. Where freeze
        // itself is unsupported (aarch64 until a wake source lands,
        // #868) the same write is refused one step earlier, as
        // EINVAL — unsupported is checked before consumer presence.
        if crate::s2idle::s2idle_supported() {
            match kobj.attr_store("state", b"freeze") {
                Some(Err(FsError::NoDevice)) => {}
                _ => return TestResult::Fail("unwired store was not refused with NoDevice"),
            }
        } else {
            match kobj.attr_store("state", b"freeze") {
                Some(Err(FsError::InvalidData)) => {}
                _ => {
                    return TestResult::Fail("unsupported freeze was not refused with InvalidData")
                }
            }
        }
        // Garbage and empty writes are EINVAL even with a consumer.
        crate::sleep_request::set_sleep_request_hook(recording_sleep_hook);
        match kobj.attr_store("state", b"bogus\n") {
            Some(Err(FsError::InvalidData)) => {}
            _ => return TestResult::Fail("garbage state was not refused with InvalidData"),
        }
        match kobj.attr_store("state", b"") {
            Some(Err(FsError::InvalidData)) => {}
            _ => return TestResult::Fail("empty store was not refused with InvalidData"),
        }
        // `decode_state` compares the whole line.
        match kobj.attr_store("state", b"freeze now\n") {
            Some(Err(FsError::InvalidData)) => {}
            _ => return TestResult::Fail("a label with more after it was not refused"),
        }
        // `hibernate()`: EPERM without `hibernation_available()`.
        if !crate::hibernate::available()
            && kobj.attr_store("state", b"disk\n") != Some(Err(FsError::OperationNotPermitted))
        {
            return TestResult::Fail("an unavailable disk was not refused with EPERM");
        }
        // An unsupported state is EINVAL and never reaches the hook.
        if !crate::sleep_request::SleepState::Mem.supported() {
            match kobj.attr_store("state", b"mem") {
                Some(Err(FsError::InvalidData)) => {}
                _ => return TestResult::Fail("unsupported mem was not refused with InvalidData"),
            }
            if STATE_HOOK_CALLS.load(core::sync::atomic::Ordering::SeqCst) != 0 {
                return TestResult::Fail("refused stores reached the policy hook");
            }
        }
        // A policy refusal propagates as EPERM. (Reachable only
        // through a supported state; in this harness that is
        // freeze on x86_64 — on aarch64 the unsupported-write
        // refusal above already pinned the freeze path.)
        if crate::s2idle::s2idle_supported() {
            STATE_HOOK_REFUSE.store(true, core::sync::atomic::Ordering::SeqCst);
            match kobj.attr_store("state", b"freeze") {
                Some(Err(FsError::OperationNotPermitted)) => {}
                _ => {
                    return TestResult::Fail(
                        "policy refusal was not mapped to OperationNotPermitted",
                    )
                }
            }
        }
        // `enter_state`: suspend-to-idle has no step for these `pm_test`
        // levels, so `freeze`, and `mem` that means it, is listed but EAGAIN.
        if crate::s2idle::s2idle_supported() {
            use crate::pm_debug::{set_test_level, PmTestLevel};
            STATE_HOOK_REFUSE.store(false, core::sync::atomic::Ordering::SeqCst);
            let _ = crate::mem_sleep::set(crate::mem_sleep::MemSleep::S2idle);
            let calls = STATE_HOOK_CALLS.load(core::sync::atomic::Ordering::SeqCst);
            for level in [PmTestLevel::Processors, PmTestLevel::Core] {
                set_test_level(level);
                let listed = kobj
                    .attr_show("state")
                    .is_some_and(|text| text.starts_with("freeze mem"));
                let freeze = kobj.attr_store("state", b"freeze\n");
                let mem = kobj.attr_store("state", b"mem\n");
                set_test_level(PmTestLevel::None);
                if !listed
                    || freeze != Some(Err(FsError::TryAgain))
                    || mem != Some(Err(FsError::TryAgain))
                {
                    return TestResult::Fail("s2idle under pm_test=core was not EAGAIN");
                }
            }
            if STATE_HOOK_CALLS.load(core::sync::atomic::Ordering::SeqCst) != calls {
                return TestResult::Fail("an s2idle refused with EAGAIN reached the policy hook");
            }
        }
        // `pm_autosleep_state() > PM_SUSPEND_ON`: EBUSY, for `mem_sleep` too.
        // `autosleep` shows the state alone, `mem` as what it stands for.
        if crate::s2idle::s2idle_supported() {
            let off = kobj.attr_show("autosleep");
            let set = kobj.attr_store("autosleep", b"mem\n");
            let on = kobj.attr_show("autosleep");
            let busy = kobj.attr_store("state", b"freeze");
            let mem_sleep = kobj.attr_store("mem_sleep", b"s2idle\n");
            let disk = kobj.attr_store("autosleep", b"disk\n") == Some(Ok(()))
                && kobj.attr_show("autosleep").as_deref() == Some("disk\n");
            let _ = kobj.attr_store("autosleep", b"off\n");
            if set != Some(Ok(()))
                || busy != Some(Err(FsError::Busy))
                || mem_sleep != Some(Err(FsError::Busy))
            {
                return TestResult::Fail("a store with autosleep on was not refused with Busy");
            }
            if off.as_deref() != Some("off\n") || on.as_deref() != Some("freeze\n") || !disk {
                return TestResult::Fail("autosleep must show the current state alone");
            }
            crate::mem_sleep::__reset_for_test();
        }
        crate::sleep_request::__test_reset_sleep_request_hook();
        crate::s2idle::__test_reset();
        TestResult::Pass
    }
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_power_state_store_refusals);

    // ── cpufreq policy attributes ────────────────────────────────────
    //
    // Nominal 100 at 3_800_000 kHz (3.8 GHz base), hardware window
    // perf 1..200 → cpuinfo 38_000..7_600_000 kHz. The reference
    // is forced so the round-trips do not depend on host CPUID.

    /// A policy kobject for a forced backend, seeded with perf
    /// 1 / 100 / 200, and its CPU. The CPU is not the one the test runs
    /// on, so a governor backend's store only marks the slot and kicks a
    /// worker that is not there: no request MSR is written.
    #[cfg(target_arch = "x86_64")]
    fn cpufreq_test_policy(
        backend: crate::cpufreq::Backend,
    ) -> Result<(u32, TcbTcbArc<narf_filesystem::sysfs::Kobject>), &'static str> {
        use crate::cpufreq;
        use narf_filesystem::sysfs::Kobject;
        let cpu = if narf_lib::percpu::current_cpu() == 0 {
            1
        } else {
            0
        };
        cpufreq::__force_backend_for_test(backend);
        crate::cpu_frequency::__set_reference_khz_for_test(3_800_000);
        cpufreq::__seed_slot_for_test(cpu, 1, 100, 200);
        let root = Kobject::new_root("cpu");
        register_cpufreq_cpu(&root, cpu);
        let policy = root
            .get_child("cpufreq")
            .and_then(|dir| dir.get_child(if cpu == 0 { "policy0" } else { "policy1" }))
            .ok_or("cpufreq policy kobject missing")?;
        Ok((cpu, policy))
    }

    /// amd-pstate-epp's files, as Linux's active mode has them: the
    /// performance and powersave policies only, powersave over the full
    /// range, `scaling_{min,max}_freq` as clamped frequency requests, and
    /// EPP writes refused with EBUSY under performance. The test policy
    /// starts as an undefined PM profile does (performance); its lowest
    /// nonlinear perf is 51, 1_938_000 kHz.
    #[cfg(target_arch = "x86_64")]
    fn cpufreq_amd_pstate_files() -> Result<(), &'static str> {
        use narf_filesystem::FsError;
        let (cpu, policy) = cpufreq_test_policy(crate::cpufreq::Backend::AmdCppc)?;
        let show = |name: &str| policy.attr_show(name);
        let store = |name: &str, data: &[u8]| policy.attr_store(name, data);
        // scaling_cur_freq is owned by the telemetry bridge, not
        // re-registered here.
        if show("scaling_cur_freq").is_some() {
            return Err("scaling_cur_freq must not be re-registered");
        }
        if show("scaling_driver").as_deref() != Some("amd-pstate-epp\n")
            || store("scaling_driver", b"acpi-cpufreq").is_some()
        {
            return Err("scaling_driver must report the detected driver read-only");
        }
        if show("scaling_available_governors").as_deref() != Some("performance powersave\n") {
            return Err("active mode must list performance and powersave only");
        }
        if show("scaling_governor").as_deref() != Some("performance\n")
            || show("energy_performance_preference").as_deref() != Some("performance\n")
            || show("energy_performance_available_preferences").as_deref() != Some("performance\n")
        {
            return Err("performance policy: EPP performance, and only that on offer");
        }
        // policy->min is the lowest nonlinear frequency even under
        // performance (the request's floor is the nominal perf).
        if show("scaling_min_freq").as_deref() != Some("1938000\n")
            || show("scaling_max_freq").as_deref() != Some("7600000\n")
            || show("cpuinfo_min_freq").as_deref() != Some("38000\n")
            || show("cpuinfo_max_freq").as_deref() != Some("7600000\n")
        {
            return Err("initial limits");
        }
        if show("cpuinfo_transition_latency").as_deref() != Some("-1\n")
            || show("affected_cpus") != Some(alloc::format!("{cpu}\n"))
            || show("related_cpus") != Some(alloc::format!("{cpu}\n"))
        {
            return Err("latency / affected / related cpus");
        }
        if store("energy_performance_preference", b"balance_performance")
            != Some(Err(FsError::Busy))
        {
            return Err("an EPP write under performance must be EBUSY");
        }
        for name in [&b"schedutil"[..], b"userspace", b"balanced", b"bogus\n"] {
            if store("scaling_governor", name) != Some(Err(FsError::InvalidData)) {
                return Err("active mode must refuse every other governor");
            }
        }
        // Powersave: the range is unchanged, boost included.
        if store("scaling_governor", b"powersave\n") != Some(Ok(()))
            || show("scaling_governor").as_deref() != Some("powersave\n")
            || show("scaling_min_freq").as_deref() != Some("1938000\n")
            || show("scaling_max_freq").as_deref() != Some("7600000\n")
            || crate::cpufreq::current_perf(cpu).map(|p| (p.min, p.max)) != Some((51, 200))
        {
            return Err("powersave must keep the full range");
        }
        if show("energy_performance_available_preferences").as_deref()
            != Some("default performance balance_performance balance_power power custom \n")
        {
            return Err("available EPP preferences under powersave");
        }
        if store("energy_performance_preference", b"power") != Some(Ok(()))
            || show("energy_performance_preference").as_deref() != Some("power\n")
            || store("energy_performance_preference", b"balance_performance\n") != Some(Ok(()))
            || show("energy_performance_preference").as_deref() != Some("balance_performance\n")
        {
            return Err("EPP stores must land and read back");
        }
        if store("energy_performance_preference", b"200") != Some(Ok(()))
            || show("energy_performance_preference").as_deref() != Some("200\n")
            || store("energy_performance_preference", b"bogus") != Some(Err(FsError::InvalidData))
            || store("energy_performance_preference", b"custom") != Some(Err(FsError::InvalidData))
        {
            return Err("a numeric EPP reads back as a number; unknown names are EINVAL");
        }
        // Writing powersave again changes nothing (power-profiles-daemon
        // writes the governor on every profile change).
        if store("scaling_governor", b"powersave") != Some(Ok(()))
            || show("energy_performance_preference").as_deref() != Some("200\n")
            || show("scaling_max_freq").as_deref() != Some("7600000\n")
        {
            return Err("rewriting powersave must keep the EPP and the range");
        }
        if store("scaling_max_freq", b"5700000") != Some(Ok(()))
            || show("scaling_max_freq").as_deref() != Some("5700000\n")
            || store("scaling_min_freq", b"38000") != Some(Ok(()))
            || show("scaling_min_freq").as_deref() != Some("38000\n")
        {
            return Err("limit stores must land and read back");
        }
        // A min above the max is clamped to it, not refused.
        if store("scaling_min_freq", b"9999999") != Some(Ok(()))
            || show("scaling_min_freq").as_deref() != Some("5700000\n")
        {
            return Err("a min above the max must clamp");
        }
        if store("scaling_max_freq", b"garbage") != Some(Err(FsError::InvalidData))
            || store("scaling_min_freq", b"") != Some(Err(FsError::InvalidData))
        {
            return Err("garbage and empty freq stores must be refused");
        }
        // No governor, so no setspeed.
        if show("scaling_setspeed").as_deref() != Some("<unsupported>\n")
            || store("scaling_setspeed", b"3800000") != Some(Err(FsError::InvalidData))
        {
            return Err("scaling_setspeed must be unsupported");
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn smoke_sysfs_cpufreq_governor_round_trip() -> TestResult {
        let cleanup = || {
            __reset_for_test();
            crate::cpufreq::__reset_for_test();
            crate::cpu_frequency::__reset_reference_khz_for_test();
        };
        cleanup();
        let r = cpufreq_amd_pstate_files();
        cleanup();
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_cpufreq_governor_round_trip
    );

    /// The governor backends (intel_pstate here) keep the four NARF
    /// governors, the perf window stores and `scaling_setspeed`.
    #[cfg(target_arch = "x86_64")]
    fn cpufreq_hwp_files() -> Result<(), &'static str> {
        use narf_filesystem::FsError;
        let (_, policy) = cpufreq_test_policy(crate::cpufreq::Backend::IntelHwp)?;
        let show = |name: &str| policy.attr_show(name);
        let store = |name: &str, data: &[u8]| policy.attr_store(name, data);
        if show("scaling_governor").as_deref() != Some("performance\n")
            || show("energy_performance_preference").as_deref() != Some("performance\n")
        {
            return Err("initial governor and EPP must be performance");
        }
        if show("scaling_min_freq").as_deref() != Some("3800000\n")
            || show("scaling_max_freq").as_deref() != Some("7600000\n")
            || show("cpuinfo_min_freq").as_deref() != Some("38000\n")
            || show("cpuinfo_max_freq").as_deref() != Some("7600000\n")
        {
            return Err("initial window must be nominal..max (Performance)");
        }
        if show("scaling_available_governors").as_deref()
            != Some("performance powersave schedutil userspace\n")
            || show("scaling_driver").as_deref() != Some("intel_pstate\n")
            || show("energy_performance_available_preferences").as_deref()
                != Some("default performance balance_performance balance_power power\n")
        {
            return Err("governor / driver / EPP lists");
        }
        // The Balanced override stays available: storing "schedutil"
        // drops the window floor to the hardware minimum and the
        // EPP back to balance_performance.
        if store("scaling_governor", b"schedutil") != Some(Ok(()))
            || show("scaling_governor").as_deref() != Some("schedutil\n")
            || show("scaling_min_freq").as_deref() != Some("38000\n")
            || show("energy_performance_preference").as_deref() != Some("balance_performance\n")
        {
            return Err("governor store schedutil must land and read back");
        }
        // Storing "performance" moves the window floor to nominal
        // and the EPP to 0x00 (the policy's own window, not a
        // sysfs-side effect).
        if store("scaling_governor", b"performance") != Some(Ok(()))
            || show("scaling_governor").as_deref() != Some("performance\n")
            || show("scaling_min_freq").as_deref() != Some("3800000\n")
            || show("energy_performance_preference").as_deref() != Some("performance\n")
        {
            return Err("performance policy must floor the window at nominal");
        }
        if store("scaling_governor", b"balanced") != Some(Err(FsError::InvalidData))
            || store("scaling_governor", b"bogus\n") != Some(Err(FsError::InvalidData))
        {
            return Err("unknown governors must be refused");
        }
        if store("scaling_max_freq", b"5700000") != Some(Ok(()))
            || show("scaling_max_freq").as_deref() != Some("5700000\n")
            || store("scaling_min_freq", b"1900000") != Some(Ok(()))
            || show("scaling_min_freq").as_deref() != Some("1900000\n")
        {
            return Err("window stores must land perf 150 / 50 and read back");
        }
        if store("scaling_min_freq", b"9999999") != Some(Err(FsError::InvalidData))
            || store("scaling_max_freq", b"garbage") != Some(Err(FsError::InvalidData))
            || store("scaling_min_freq", b"") != Some(Err(FsError::InvalidData))
        {
            return Err("min above max, garbage and empty stores must be refused");
        }
        if store("energy_performance_preference", b"power") != Some(Ok(()))
            || show("energy_performance_preference").as_deref() != Some("power\n")
            || store("energy_performance_preference", b"default") != Some(Ok(()))
            || show("energy_performance_preference").as_deref() != Some("balance_performance\n")
            || store("energy_performance_preference", b"bogus") != Some(Err(FsError::InvalidData))
        {
            return Err("EPP profile stores");
        }
        if show("scaling_setspeed").as_deref() != Some("<unsupported>\n")
            || store("scaling_setspeed", b"3800000") != Some(Err(FsError::InvalidData))
            || store("scaling_governor", b"userspace\n") != Some(Ok(()))
            || store("scaling_setspeed", b"4294967296") != Some(Err(FsError::InvalidData))
            || store("scaling_setspeed", b"3800000\n") != Some(Ok(()))
            || show("scaling_setspeed").as_deref() != Some("3800000\n")
        {
            return Err("userspace governor must accept a kHz request and report it");
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn smoke_sysfs_cpufreq_hwp_governor_round_trip() -> TestResult {
        let cleanup = || {
            __reset_for_test();
            crate::cpufreq::__reset_for_test();
            crate::cpu_frequency::__reset_reference_khz_for_test();
        };
        cleanup();
        let r = cpufreq_hwp_files();
        cleanup();
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_cpufreq_hwp_governor_round_trip
    );

    /// EPP attributes exist only for the HWP / CPPC backends;
    /// `acpi-cpufreq` gets the governor and window knobs but no
    /// EPP knobs (Linux adds them only for intel_pstate /
    /// amd-pstate-epp).
    #[cfg(target_arch = "x86_64")]
    fn smoke_sysfs_cpufreq_epp_absent_without_epp_backend() -> TestResult {
        use crate::cpufreq;
        use narf_filesystem::sysfs::Kobject;
        let cleanup = || {
            __reset_for_test();
            cpufreq::__reset_for_test();
        };
        cleanup();
        cpufreq::__force_backend_for_test(cpufreq::Backend::AcpiPss);
        cpufreq::__seed_slot_for_test(0, 1, 100, 200);
        let root = Kobject::new_root("cpu");
        register_cpufreq_cpu(&root, 0);
        let policy = match root
            .get_child("cpufreq")
            .and_then(|dir| dir.get_child("policy0"))
        {
            Some(p) => p,
            None => {
                cleanup();
                return TestResult::Fail("cpufreq/policy0 kobject missing");
            }
        };
        if policy.has_attr("scaling_setspeed")
            || policy.attr_show("energy_performance_preference").is_some()
            || policy
                .attr_show("energy_performance_available_preferences")
                .is_some()
        {
            cleanup();
            return TestResult::Fail("EPP attrs must be absent for acpi-cpufreq");
        }
        if policy.attr_show("scaling_driver").as_deref() != Some("acpi-cpufreq\n") {
            cleanup();
            return TestResult::Fail("scaling driver must be acpi-cpufreq");
        }
        if policy.attr_store("scaling_governor", b"powersave") != Some(Ok(()))
            || policy.attr_show("scaling_governor").as_deref() != Some("powersave\n")
        {
            cleanup();
            return TestResult::Fail("governor must still work without EPP");
        }
        cleanup();
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_sysfs_cpufreq_epp_absent_without_epp_backend
    );

    /// A CPU without a policy (backend live, but the CPU's bring-up
    /// failed or its worker has not seeded the slot yet) reads empty
    /// and refuses stores; that is not a missing backend.
    #[cfg(target_arch = "x86_64")]
    fn smoke_sysfs_cpufreq_unseeded_cpu() -> TestResult {
        use crate::cpufreq;
        use narf_filesystem::sysfs::Kobject;
        use narf_filesystem::FsError;
        let cleanup = || {
            __reset_for_test();
            cpufreq::__reset_for_test();
        };
        cleanup();
        cpufreq::__force_backend_for_test(cpufreq::Backend::AmdCppc);
        let root = Kobject::new_root("cpu");
        register_cpufreq_cpu(&root, 0);
        let policy = match root
            .get_child("cpufreq")
            .and_then(|dir| dir.get_child("policy0"))
        {
            Some(p) => p,
            None => {
                cleanup();
                return TestResult::Fail("cpufreq/policy0 kobject missing");
            }
        };
        if policy.attr_show("scaling_governor").as_deref() != Some("") {
            cleanup();
            return TestResult::Fail("unseeded governor must read empty");
        }
        if policy.attr_store("scaling_governor", b"performance") != Some(Err(FsError::InvalidData))
        {
            cleanup();
            return TestResult::Fail("unseeded governor store must be refused");
        }
        if policy.attr_show("scaling_driver").as_deref() != Some("amd-pstate-epp\n") {
            cleanup();
            return TestResult::Fail("driver name does not need a seeded slot");
        }
        if policy.attr_show("cpuinfo_min_freq").as_deref() != Some("")
            || policy.attr_show("scaling_min_freq").as_deref() != Some("")
            || policy.attr_show("energy_performance_preference").as_deref() != Some("")
        {
            cleanup();
            return TestResult::Fail("unseeded freq and EPP attrs must read empty");
        }
        cleanup();
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("power/sysfs_bridge", smoke_sysfs_cpufreq_unseeded_cpu);

    /// #2745: an EC timeout used to blank the battery supply (EIO on
    /// every attribute) until the next good read. Linux keeps the last
    /// good `_BIX` / `_BST` across a failed update; so does the bridge,
    /// for a transient error only.
    fn smoke_battery_reading_keeps_last_good_on_timeout() -> TestResult {
        use crate::battery::BatteryError;
        let good = battery_reading_fixture(0);
        let failed = |present, info, status| BatteryReading {
            present,
            info,
            status,
            system_supplied: true,
            alarm: Some(7),
        };

        // _BST timed out: the status is the last good one, the rest fresh.
        let kept =
            failed(Ok(true), good.info.clone(), Err(BatteryError::Timeout)).keep_last_good(&good);
        if kept.status != good.status
            || kept.property("status").ok().as_deref() != Some("Discharging\n")
        {
            return TestResult::Fail("timed-out _BST blanked the battery status");
        }
        if !kept.system_supplied || kept.alarm != Some(7) {
            return TestResult::Fail("retention replaced the fresh non-firmware fields");
        }
        // Info timed out too.
        let kept = failed(
            Ok(true),
            Err(BatteryError::Timeout),
            Err(BatteryError::Timeout),
        )
        .keep_last_good(&good);
        if kept.info != good.info || kept.property("capacity").ok().as_deref() != Some("50\n") {
            return TestResult::Fail("timed-out _BIX blanked the battery info");
        }
        // _STA timed out: the whole previous firmware reading stands.
        let kept = failed(
            Err(BatteryError::Timeout),
            Err(BatteryError::NotPresent),
            Err(BatteryError::NotPresent),
        )
        .keep_last_good(&good);
        if kept.present != Ok(true) || kept.info != good.info || kept.status != good.status {
            return TestResult::Fail("timed-out _STA dropped the battery");
        }
        // Nothing good to keep: the timeout surfaces as an I/O error.
        let first = failed(Ok(true), good.info.clone(), Err(BatteryError::Timeout)).keep_last_good(
            &failed(
                Ok(true),
                Err(BatteryError::Timeout),
                Err(BatteryError::Timeout),
            ),
        );
        if first.status != Err(BatteryError::Timeout) {
            return TestResult::Fail("a timeout fabricated a status with nothing cached");
        }
        // Permanent failures and a removed battery replace the old state.
        for error in [
            BatteryError::EvalFailed,
            BatteryError::MethodMissing,
            BatteryError::InvalidField,
        ] {
            let fresh = failed(Ok(true), good.info.clone(), Err(error)).keep_last_good(&good);
            if fresh.status != Err(error) {
                return TestResult::Fail("a permanent _BST failure served a stale status");
            }
        }
        let removed = failed(
            Ok(false),
            Err(BatteryError::NotPresent),
            Err(BatteryError::NotPresent),
        )
        .keep_last_good(&good);
        if removed.present != Ok(false)
            || removed.status.is_ok()
            || removed.property("status") != Err(narf_filesystem::FsError::NoDevice)
        {
            return TestResult::Fail("a removed battery kept its last reading");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/sysfs_bridge",
        smoke_battery_reading_keeps_last_good_on_timeout
    );
}
