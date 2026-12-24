// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2001, 2002 Andy Grover <andrew.grover@intel.com>
// Copyright (C) 2001, 2002 Paul Diefenbaugh <paul.s.diefenbaugh@intel.com>
// Linux sources for portions of this file:
// - drivers/acpi/thermal.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/acpi/thermal.c
//   Original authors: Andy Grover, Paul Diefenbaugh
// Modified for NARF. Attribution updated 2026-12-04.
// Modified for NARF, 2026-12-09: the passive trip's validity and processor
// binding (acpi_thermal_init_trip, update_trip_devices,
// acpi_thermal_should_bind_cdev, as of e4865a56d013).

//! ACPI Thermal Zones (`PNP0C0F` / `ThermalZone` namespace nodes).
//!
//! Spec: ACPI 6.5 §11 (Thermal Management).
//!   <https://uefi.org/specs/ACPI/>
//!
//! Adapted from Linux's `drivers/thermal/` (GPL-2.0-or-later) and
//! `drivers/acpi/thermal.c`. NARF is GPL-2.0-or-later since
//! 2026-05-20.
//!
//! # Layering vs `power/src/thermal.rs`
//!
//! `power::thermal` (sibling module) provides the **generic** thermal
//! registry: a generic `ThermalZone` with milli-degree-C readings,
//! subscriber callbacks, and active-cooling step policies. Drivers
//! (ACPI, intel-coretemp, k10temp, ...) all feed into it.
//!
//! This module is the **ACPI-specific** view: walking
//! `NodeKind::ThermalZone` and the `PNP0C0F` HID, evaluating `_TMP`,
//! `_PSV`, `_CRT`, `_HOT`, `_TC1`, `_TC2`, `_AC0..9` — the typed
//! ACPI trip-point table that `acpi_thermal.c` builds in Linux.
//!
//! Filename diverges from the brief's `thermal.rs` because that name
//! is already taken by the generic registry; the brief's intent
//! ("ACPI thermal module under `power/`") is honoured.
//!
//! # Units
//!
//! Per ACPI 6.5 §11.4, every temperature object returns **tenths of
//! Kelvin (deciKelvin)**. `temperature_c_milli()` converts to
//! millidegrees Celsius so it composes with the generic
//! `power::thermal::record_temp` surface (which already speaks
//! milli-C). Callers that want plain Celsius read the milli value and
//! divide by 1000.
//!
//! `_TC1` and `_TC2` (passive cooling coefficients) are unit-free
//! integers and are returned raw.
//!
//! # Object shapes: Name vs Method
//!
//! ACPI evaluates these as *objects*, and firmware declares them in
//! both shapes: `_TMP` is almost always a Method, but the trip points
//! (`_CRT`/`_PSV`/`_ACx`) are usually **Name objects** holding the
//! deciKelvin integer (`Name (_CRT, 0x0E94)`). `evaluate_method`
//! rejects non-Method nodes, so every read in this module goes
//! through `evaluate_object_int`, which falls back to the Name's
//! parser-decoded value — the same idiom `crate::suspend` uses for
//! `\_S3_`. Reading trip points as methods only silently yields an
//! empty trip table on the dominant firmware shape (#986).

use alloc::string::String;
use alloc::vec::Vec;

use narf_aml::eval::{evaluate_method, evaluate_method_value};
use narf_aml::{find_all_devices_by_hid, find_node, for_each_node_of_kind, NodeKind};

/// One ACPI Thermal Zone. Cheap to clone (just the path).
///
/// The path is the FULL namespace path the AML interpreter knows the
/// zone by — e.g. `"\\_TZ.TZ00"` or `"\\_SB.PCI0.LPCB.EC0.TZ00"`. All
/// trip-point method invocations are computed as `<path>.<method>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThermalZone {
    pub path: String,
}

/// Trip points reported by a Thermal Zone, in millidegrees Celsius.
///
/// `None` means the zone doesn't expose that trip. ACPI 6.5 §11.4
/// makes all trip points optional; the zone is still useful with
/// just `_TMP` (it lets the OS read temperature, but provides no
/// thresholds for action). The cooling governor decides what to do
/// when missing trip points leave a band unbounded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThermalTripPoints {
    /// `_CRT`: Critical temperature (system must shut down). Top of
    /// the priority order; if `_CRT` is reached, no other trip
    /// matters.
    pub critical_milli_c: Option<i32>,
    /// `_HOT`: System hot (above which the OS should hibernate or
    /// otherwise preserve user state). Optional; many laptops omit
    /// `_HOT` and only expose `_CRT`.
    pub hot_milli_c: Option<i32>,
    /// `_PSV`: Passive cooling trip. Above this, the OS should
    /// throttle CPU / GPU clocks rather than spin up fans.
    pub passive_milli_c: Option<i32>,
    /// `_AC0`..=`_AC9`: Active cooling trips. Index N drives fan
    /// level N (lower N = more aggressive cooling, per ACPI 6.5
    /// §11.4.5). `None` slots are zones with fewer than N+1 levels.
    pub active_milli_c: [Option<i32>; 10],
    /// `_TC1`: Passive cooling thermal-constant 1. Unit-free integer
    /// per ACPI 6.5 §11.4.13 (passive cooling formula coefficient).
    pub tc1: Option<u64>,
    /// `_TC2`: Passive cooling thermal-constant 2. Same shape as
    /// `_TC1`.
    pub tc2: Option<u64>,
}

/// Fan device paths returned by `_ALx` (Active cooling fan List).
///
/// ACPI 6.5 §11.4.5: `_AL0`..`_AL9` each return a Package of
/// `ObjectReference` values, one per fan device that should be
/// engaged at that active-cooling level. This struct holds the
/// string paths of those references so the thermal governor can
/// call `acpi_fan.set_control()` on each.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActiveCoolingList {
    /// Fully-qualified namespace paths of the fans for this level.
    /// May be empty if the zone has no `_AL{N}` or the package is empty.
    pub fans: Vec<String>,
}

/// Processor device paths returned by `_PSL` (Passive cooling
/// processor List). ACPI 6.5 §11.4.12: `_PSL` returns a Package of
/// `ObjectReference` values, one per processor that should be
/// throttled when `_PSV` is crossed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PassiveCoolingList {
    /// Fully-qualified namespace paths of the processor objects
    /// to throttle. May be empty if `_PSL` is absent.
    pub processors: Vec<String>,
}

/// Errors from a `ThermalZone` query.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThermalError {
    /// Required method (`_TMP` typically) is absent from the zone.
    MethodMissing,
    /// `_TMP` returned 0 or 0xFFFF_FFFF — sensor offline. The Linux
    /// thermal core treats this the same way: drop the sample, don't
    /// poison the running average.
    SensorOffline,
}

/// Highest-priority trip point a given temperature has crossed.
/// Precedence per ACPI 6.5 §11.4: Critical > Hot > Passive > Active.
/// Active sub-orders by index (AC0 highest urgency to AC9 lowest);
/// within Active we report the deepest one crossed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ActiveTrip {
    None,
    /// `_ACx`: index 0..=9, where 0 is the most aggressive cooling
    /// level (also the lowest temperature threshold among the
    /// declared `_ACx` set on a sane firmware).
    Active(u8),
    /// Above `_PSV`.
    Passive,
    /// Above `_HOT`.
    Hot,
    /// Above `_CRT`. System should shut down.
    Critical,
}

/// Evaluate an ACPI object that yields an integer, in either of the
/// two shapes firmware uses: a Method returning one, or a Name
/// holding one. `evaluate_method` alone returns `MethodNotFound` for
/// Name objects — and trip points are Names in most DSDTs — so on
/// any method-evaluation failure we fall back to the value the AML
/// parser decoded for the Name node. The fallback can only succeed
/// for Name nodes: the parser stores `value: None` for Methods, so a
/// Method that exists but fails to evaluate still yields `None`.
fn evaluate_object_int(path: &str) -> Option<u64> {
    // A trip-point method must return an Integer: a void method
    // fails closed with `NoReturnValue` instead of reading as a
    // fabricated 0 (0 deciKelvin would trip every threshold).
    if let Ok(v) = evaluate_method_value(path, &[]) {
        return Some(v.as_integer());
    }
    match find_node(path).and_then(|n| n.value) {
        Some(narf_aml::NameValue::Integer(v)) => Some(v),
        _ => None,
    }
}

impl ThermalZone {
    /// Evaluate `<path>._TMP` and return the current temperature in
    /// millidegrees Celsius. ACPI returns tenths of Kelvin; we
    /// convert.
    pub fn temperature_c_milli(&self) -> Result<i32, ThermalError> {
        let mut method = self.path.clone();
        method.push_str("._TMP");
        let dk = evaluate_object_int(&method).ok_or(ThermalError::MethodMissing)?;
        // ACPI uses 0xFFFF_FFFF as the sensor-offline sentinel; some
        // firmware reports 0 (absolute zero) when the sensor isn't
        // wired up. Both are nonsense values.
        if dk == 0 || dk == 0xFFFF_FFFF {
            return Err(ThermalError::SensorOffline);
        }
        Ok(decik_to_milli_c(dk))
    }

    /// Convenience: temperature in integer Celsius, truncating
    /// toward negative infinity. Useful for diagnostics where one
    /// degree of precision is plenty.
    pub fn temperature_c(&self) -> Result<i32, ThermalError> {
        self.temperature_c_milli().map(|m| m / 1000)
    }

    /// Read all trip points from this zone in one shot. Missing
    /// methods are returned as `None`; never errors.
    pub fn trip_points(&self) -> ThermalTripPoints {
        let mut active_milli_c = [None; 10];
        for (i, slot) in active_milli_c.iter_mut().enumerate() {
            // Method names are `_AC0` .. `_AC9`; assemble cheaply.
            let name = [b'_', b'A', b'C', b'0' + i as u8];
            // SAFETY: bytes 0..=9 are all valid ASCII.
            let s = core::str::from_utf8(&name).unwrap();
            *slot = self.read_dk_milli(s);
        }
        ThermalTripPoints {
            critical_milli_c: self.read_dk_milli("_CRT"),
            hot_milli_c: self.read_dk_milli("_HOT"),
            passive_milli_c: self.read_dk_milli("_PSV"),
            active_milli_c,
            tc1: self.read_int("_TC1"),
            tc2: self.read_int("_TC2"),
        }
    }

    /// Helper: read a trip-point object (Method or Name) that yields
    /// deciKelvin, convert to milli-C. `None` if the object is
    /// missing or its value doesn't make sense as a temperature.
    fn read_dk_milli(&self, leaf: &str) -> Option<i32> {
        let mut method = self.path.clone();
        method.push('.');
        method.push_str(leaf);
        let dk = evaluate_object_int(&method)?;
        // Same sentinel-rejection as `_TMP`. A 0 deciK trip point is
        // nonsense (would mean "throttle below absolute zero").
        if dk == 0 || dk == 0xFFFF_FFFF {
            return None;
        }
        // Linux acpi_thermal_get_critical_trip rejects firmware _CRT at or
        // below 273.2 K. Some NUCs return 2732 for both _CRT and _TMP,
        // which would hold the CPU at its thermal minimum on every poll.
        if leaf == "_CRT" && dk <= 2732 {
            return None;
        }
        Some(decik_to_milli_c(dk))
    }

    /// Return the list of fan device paths for active cooling level `n`
    /// (`_AL0`..`_AL9`). ACPI 6.5 §11.4.5.
    ///
    /// Returns an empty `ActiveCoolingList` when the zone has no `_ALn`
    /// or when the returned Package contains no recognisable paths.
    /// The list is a snapshot — safe to hold without the AML lock.
    pub fn active_cooling_list(&self, level: u8) -> ActiveCoolingList {
        // Build method name "_ALn".
        if level > 9 {
            return ActiveCoolingList::default();
        }
        let mut name = [0u8; 4];
        name[0] = b'_';
        name[1] = b'A';
        name[2] = b'L';
        name[3] = b'0' + level;
        let leaf = core::str::from_utf8(&name).unwrap();
        let mut method = self.path.clone();
        method.push('.');
        method.push_str(leaf);
        let v = match evaluate_method(&method, &[]) {
            Ok(v) => v,
            Err(_) => return ActiveCoolingList::default(),
        };
        let fans = match v {
            narf_aml::Value::Package(pkg) => pkg
                .into_iter()
                .filter_map(|item| match item {
                    narf_aml::Value::String(s) => Some(s),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        ActiveCoolingList { fans }
    }

    /// Return the list of processor device paths for passive cooling
    /// (`_PSL`). ACPI 6.5 §11.4.12.
    ///
    /// The list is what Linux's `acpi_evaluate_reference` yields: `_PSL`,
    /// a Name or a Method, must evaluate to a non-empty Package whose
    /// every element references a namespace object. Anything else (no
    /// `_PSL`, an empty Package, an element that is not a reference) is
    /// an evaluation failure and returns an empty `PassiveCoolingList`.
    pub fn passive_cooling_list(&self) -> PassiveCoolingList {
        let mut path = self.path.clone();
        path.push_str("._PSL");
        // The strict evaluator returns a package element naming a
        // Processor or Device as that object's path.
        let Ok(narf_aml::Value::Package(items)) =
            narf_aml::eval::strict::evaluate_object(&path, &[])
        else {
            return PassiveCoolingList::default();
        };
        let mut processors = Vec::with_capacity(items.len());
        for item in items {
            match item {
                narf_aml::Value::String(s) => processors.push(s),
                _ => return PassiveCoolingList::default(),
            }
        }
        PassiveCoolingList { processors }
    }

    /// The zone's passive trip in milli-C, when the zone passively cools
    /// processors: Linux's `acpi_thermal_init_trip(tz,
    /// ACPI_THERMAL_TRIP_PASSIVE)`. The trip exists only when `_TC1`,
    /// `_TC2` and one of `_TFP` / `_TSP` evaluate
    /// (`passive_trip_params_init`), `_PSV` is a temperature, and `_PSL`
    /// lists the devices to throttle (`update_trip_devices`; Linux logs
    /// "_PSL evaluation failure" and leaves the trip invalid). A zone
    /// with `_PSV` but no `_PSL` has no passive trip and throttles
    /// nothing.
    pub fn processor_passive_trip_milli_c(&self) -> Option<i32> {
        let evaluates = |leaf: &str| {
            let mut path = self.path.clone();
            path.push('.');
            path.push_str(leaf);
            evaluate_object_int(&path).is_some()
        };
        if !evaluates("_TC1") || !evaluates("_TC2") || !(evaluates("_TFP") || evaluates("_TSP")) {
            return None;
        }
        let trip = self.read_dk_milli("_PSV")?;
        (!self.passive_cooling_list().processors.is_empty()).then_some(trip)
    }

    /// How often the firmware wants the zone read ([`Delays`]).
    pub fn polling_delays(&self) -> Delays {
        let integer = |leaf: &str| {
            let mut path = self.path.clone();
            path.push('.');
            path.push_str(leaf);
            evaluate_object_int(&path)
        };
        let passive_ms = if self.processor_passive_trip_milli_c().is_some() {
            integer("_TFP")
                .or_else(|| integer("_TSP").map(|ds| ds.saturating_mul(100)))
                .unwrap_or(0)
        } else {
            0
        };
        Delays {
            polling_ms: integer("_TZP").unwrap_or(0).saturating_mul(100),
            passive_ms,
        }
    }

    /// Helper: read an object (Method or Name) that yields a plain
    /// integer.
    fn read_int(&self, leaf: &str) -> Option<u64> {
        let mut method = self.path.clone();
        method.push('.');
        method.push_str(leaf);
        let i = evaluate_object_int(&method)?;
        if i == 0xFFFF_FFFF {
            None
        } else {
            Some(i)
        }
    }
}

/// Convert deciKelvin (tenths of a degree Kelvin, ACPI's native unit)
/// to millidegrees Celsius. The +/- 273.15 K offset becomes 273_150
/// milli-C.
///
/// Examples (from a Renoir 4700U DSDT):
///   3132 deciK = 313.2 K = 40.05 C = 40_050 milli-C
///   3732 deciK = 373.2 K = 100.05 C = 100_050 milli-C  (typical _CRT)
#[inline]
pub fn decik_to_milli_c(deci_k: u64) -> i32 {
    // T_milli_c = T_dk * 100 - 273_150
    // (multiplications are u64, then we cast to i32 once we've
    // subtracted the offset.)
    let scaled = deci_k.saturating_mul(100) as i64;
    (scaled - 273_150) as i32
}

/// Reverse of [`decik_to_milli_c`] — for test ergonomics.
#[inline]
pub fn milli_c_to_decik(milli_c: i32) -> u64 {
    let k = (milli_c as i64) + 273_150;
    if k <= 0 {
        return 0;
    }
    (k as u64) / 100
}

/// Apply ACPI 6.5 §11.4 trip-point precedence to a given temperature
/// (in milli-C) against a trip-point set. Returns the highest-priority
/// trip the temperature has reached or exceeded.
///
/// Precedence (highest to lowest):
///   1. Critical (`_CRT`)
///   2. Hot (`_HOT`)
///   3. Passive (`_PSV`)
///   4. Active (`_ACx`) — among declared `_ACx`, the **deepest** one
///      whose threshold the temperature has crossed wins. ACPI 6.5
///      §11.4.5: `_AC0` is the **highest-numbered cooling level**
///      (most aggressive fan speed), so among `_AC0..9` the one with
///      the **lowest** index whose threshold we crossed wins. We
///      report the index in the returned `Active(N)`.
pub fn classify(milli_c: i32, trips: &ThermalTripPoints) -> ActiveTrip {
    if let Some(crit) = trips.critical_milli_c {
        if milli_c >= crit {
            return ActiveTrip::Critical;
        }
    }
    if let Some(hot) = trips.hot_milli_c {
        if milli_c >= hot {
            return ActiveTrip::Hot;
        }
    }
    if let Some(psv) = trips.passive_milli_c {
        if milli_c >= psv {
            return ActiveTrip::Passive;
        }
    }
    // ACPI §11.4.5: _AC0 is most aggressive cooling. Conventionally
    // _AC0 > _AC1 > ... > _AC9 by temperature, so scan low index
    // first; the first one we exceed is the most-aggressive crossed.
    for i in 0..10 {
        if let Some(t) = trips.active_milli_c[i] {
            if milli_c >= t {
                return ActiveTrip::Active(i as u8);
            }
        }
    }
    ActiveTrip::None
}

/// Enumerate every ACPI Thermal Zone in the namespace. Combines two
/// sources: `NodeKind::ThermalZone` (the AML keyword-declared zones)
/// and `find_all_devices_by_hid("PNP0C0F")` (the device-tree form).
/// Deduplicated by path.
pub fn enumerate() -> Vec<ThermalZone> {
    let mut paths: Vec<String> = Vec::new();
    for_each_node_of_kind(NodeKind::ThermalZone, |n| {
        paths.push(n.path.clone());
    });
    for node in find_all_devices_by_hid("PNP0C0F") {
        // Skip duplicates — a zone CAN have both forms (one declares
        // a ThermalZone(...) block, the other declares a Device(...)
        // with HID=PNP0C0F that contains the same methods).
        if !paths.contains(&node.path) {
            paths.push(node.path);
        }
    }
    paths.into_iter().map(|path| ThermalZone { path }).collect()
}

// ── Bridge to the generic `crate::thermal` registry ─────────────────
//
// `crate::thermal` is the unified cooling-policy surface (sensor +
// warn/crit + subscribe + StepPolicy). ACPI zones discovered here
// register into that registry so fan / CPU-throttle / NVMe-temp
// consumers see one cohesive zone list instead of two siloed views.
//
// This bridge is the SINGLE ACPI→generic registration/sampling path
// (#910): `drivers/platform`'s thermal initcall calls
// `register_with_generic_registry` and runs `monitor`; the platform
// crate carries no zone model of its own.
//
// When a zone is read (Linux `thermal_core.c` `monitor_thermal_zone` and
// `thermal.c` `acpi_thermal_notify`): once when registered, when the
// firmware sends `Notify (zone, 0x80 / 0x81 / 0x82)`, after a resume, and
// periodically only if the firmware asks for it: every `_TZP`, or every
// `_TFP` / `_TSP` while above the passive trip. A zone without them is not
// polled. `_TMP` is AML that may sleep and wait for the EC, so it runs in
// `monitor`'s task with interrupts on and without the bridge's lock.
//
// Mapping rules (the trip-point precedence at `classify()` decides):
//   crit_milli  ← _CRT  (fall back to _HOT, else i32::MAX)
//   warn_milli  ← _PSV  (fall back to _AC0, else crit_milli/2)
// Zones with no sensor (`_TMP` MethodMissing) are skipped — the
// generic registry doesn't represent abstract zones.
//
// Processor passive cooling is bound per zone, as Linux binds its
// "Processor" cooling device (`acpi_thermal_should_bind_cdev`): only a
// zone whose passive trip is valid and whose `_PSL` lists devices
// throttles processors ([`ThermalZone::processor_passive_trip_milli_c`]).
// Such a zone contributes the registry policy's level for its state;
// the processors get the highest level any of them asks for. A zone
// without `_PSL` (a board's placeholder zone sitting at its own `_PSV`,
// say) reaches the fans through the registry and no processor.

use crate::thermal as generic;
use alloc::vec::Vec as AVec;
use core::fmt::Write;
use core::future::Future;
use core::sync::atomic::{AtomicU8, Ordering};
use core::task::{Poll, Waker};
use narf_capabilities::{Cap, Grant};
use narf_lib::sync::IrqSafeSpinLock;
use narf_time::timer::{jiffies, msecs_to_jiffies, round_jiffies_relative, HZ};

/// One ACPI zone in the generic registry.
#[derive(Clone, Debug)]
struct Bridged {
    /// The zone's ACPI path.
    path: String,
    /// Its generic registry id.
    id: u32,
    /// The trip above which the zone passively cools processors, if it does.
    passive_trip: Option<i32>,
    /// `tz->passive`: the last reading was at or above that trip.
    passive: bool,
    /// The cooling level this zone last asked of the processors; 0 for
    /// a zone that does not cool them.
    processor_level: u8,
    /// `polling_delay_jiffies` (`_TZP`); 0 for none.
    polling_delay: u64,
    /// `passive_delay_jiffies` (`_TFP` / `_TSP`); 0 for none.
    passive_delay: u64,
    /// `recheck_delay_jiffies`: the wait before the next attempt to read a
    /// `_TMP` that failed.
    recheck_delay: u64,
    /// The jiffy of the next check; `None` until something asks for one.
    next_check: Option<u64>,
    /// The firmware changed the trip points or their devices.
    trips_changed: bool,
}

/// `THERMAL_RECHECK_DELAY` and `THERMAL_MAX_RECHECK_DELAY`, jiffies.
const RECHECK_DELAY: u64 = HZ / 4;
const MAX_RECHECK_DELAY: u64 = 120 * HZ;

/// `ACPI_THERMAL_NOTIFY_TEMPERATURE`, `_THRESHOLDS`, `_DEVICES`.
const NOTIFY_TEMPERATURE: u64 = 0x80;
const NOTIFY_THRESHOLDS: u64 = 0x81;
const NOTIFY_DEVICES: u64 = 0x82;

impl Bridged {
    /// A zone just registered: it is checked at once
    /// (`thermal_zone_device_enable`).
    fn new(path: String, id: u32, passive_trip: Option<i32>, delays: Delays) -> Self {
        Self {
            path,
            id,
            passive_trip,
            passive: false,
            processor_level: 0,
            polling_delay: msecs_to_jiffies(delays.polling_ms),
            passive_delay: msecs_to_jiffies(delays.passive_ms),
            recheck_delay: RECHECK_DELAY,
            next_check: Some(jiffies()),
            trips_changed: false,
        }
    }

    /// `monitor_thermal_zone`: when to look again after a `_TMP` that was
    /// evaluated, with its reading if it was a temperature.
    fn schedule(&mut self, reading: Option<i32>) {
        if let Some(milli_c) = reading {
            self.recheck_delay = RECHECK_DELAY;
            self.passive = self.passive_trip.is_some_and(|trip| milli_c >= trip);
        }
        let delay = if self.passive && self.passive_delay != 0 {
            self.passive_delay
        } else {
            self.polling_delay
        };
        if delay != 0 {
            self.check_in(delay);
        }
    }

    /// `thermal_zone_recheck` after a `_TMP` that failed: look again after a
    /// delay that grows by half each time. Returns whether the zone was given
    /// up instead: it is not read again until the firmware or a resume asks.
    fn schedule_recheck(&mut self) -> bool {
        let delay = self.recheck_delay;
        self.recheck_delay += (delay / 2).max(1);
        if self.recheck_delay > MAX_RECHECK_DELAY {
            self.recheck_delay = RECHECK_DELAY;
            return true;
        }
        self.check_in(delay);
        false
    }

    /// `thermal_zone_device_set_polling`, which keeps an earlier request that
    /// came in while the zone was being read.
    fn check_in(&mut self, delay: u64) {
        let delay = if delay > HZ {
            round_jiffies_relative(delay)
        } else {
            delay
        };
        let at = jiffies().saturating_add(delay);
        self.next_check = Some(self.next_check.map_or(at, |queued| queued.min(at)));
    }
}

/// The polling delays the firmware asks for, in milliseconds; 0 for none.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Delays {
    /// `_TZP`, given in tenths of a second
    /// (`acpi_thermal_get_polling_frequency`).
    pub polling_ms: u64,
    /// While above the passive trip: `_TFP` in milliseconds, else `_TSP` in
    /// tenths of a second (`passive_trip_params_init`). Only a zone with a
    /// passive trip has one.
    pub passive_ms: u64,
}

impl Delays {
    /// `thermal_zone_device_register_with_trips` refuses (-EINVAL) a zone
    /// polled less often while passive than otherwise.
    fn valid(&self) -> bool {
        self.polling_ms == 0 || self.passive_ms <= self.polling_ms
    }
}

/// The bridged zones, held for the lifetime of the boot. The lock is for
/// short copies: no AML is evaluated and no cooling device driven under it.
static BRIDGE: IrqSafeSpinLock<AVec<Bridged>> = IrqSafeSpinLock::new(AVec::new());

/// [`monitor`]'s waker, for a check asked for while it sleeps.
static MONITOR_WAKER: IrqSafeSpinLock<Option<Waker>> = IrqSafeSpinLock::new(None);

/// The cooling level last driven to the processors.
static PROCESSOR_PASSIVE_LEVEL: AtomicU8 = AtomicU8::new(0);

/// The passive cooling level the processor-bound zones ask for: 0 when
/// none of them is above its passive trip, or none exists.
pub fn processor_passive_level() -> u8 {
    PROCESSOR_PASSIVE_LEVEL.load(Ordering::Acquire)
}

/// A reading of the bridged zone at `index`: into the generic registry, and,
/// for a zone that cools processors, into the level it asks of them. Returns
/// whether the registry took the reading.
fn record_sample(index: usize, milli_c: i32) -> bool {
    let Some((id, cools_processors)) = BRIDGE
        .lock()
        .get(index)
        .map(|z| (z.id, z.passive_trip.is_some()))
    else {
        return false;
    };
    // Not under the bridge lock: a crossing drives the fans, which is AML.
    let Ok(state) = generic::record_temp(id, milli_c) else {
        return false;
    };
    let level = if cools_processors {
        generic::policy_level(id, state, milli_c).unwrap_or(0)
    } else {
        0
    };
    with_zone(index, id, |zone| zone.processor_level = level);
    true
}

/// Run `f` on the zone at `index` if it still is the one with registry `id`.
fn with_zone(index: usize, id: u32, f: impl FnOnce(&mut Bridged)) {
    if let Some(zone) = BRIDGE.lock().get_mut(index).filter(|z| z.id == id) {
        f(zone);
    }
}

/// Drive the processors to the highest level the bound zones ask for,
/// when that changed. Not under the bridge lock: on amd-pstate this
/// writes every policy's request on its own CPU.
fn drive_processor_passive(level: u8) {
    if PROCESSOR_PASSIVE_LEVEL.swap(level, Ordering::AcqRel) != level {
        #[cfg(target_arch = "x86_64")]
        crate::cpufreq::processor_passive_cooling(level);
    }
}

/// Discover every ACPI Thermal Zone, register it with the generic
/// `crate::thermal` registry, and remember it for [`monitor`].
///
/// Returns the number of zones newly registered. Idempotent — call
/// once at Stage::Subsys (from `drivers/platform`'s thermal initcall)
/// or whenever the namespace is stable; a second call after the bridge
/// is populated re-walks but does NOT double-register existing paths.
///
/// Registration failures are logged, not swallowed (#907): a zone that
/// cannot register is exactly the dead-loop failure mode this bridge
/// exists to eliminate, and it must be visible in the boot log.
pub fn register_with_generic_registry(cap: &Cap<generic::Thermal, Grant>) -> usize {
    let mut newly_registered = 0usize;
    for zone in enumerate() {
        if BRIDGE.lock().iter().any(|b| b.path == zone.path) {
            continue;
        }
        // Skip sensorless zones — generic registry assumes a
        // temperature can always be reported, and ACPI zones that
        // exist purely to host trip-points without a `_TMP` aren't
        // useful to cooling policy.
        if zone.temperature_c_milli().is_err() {
            continue;
        }
        let trips = zone.trip_points();
        let crit_milli = trips
            .critical_milli_c
            .or(trips.hot_milli_c)
            .unwrap_or(i32::MAX);
        let warn_milli = warn_threshold(&trips, crit_milli);
        let delays = zone.polling_delays();
        if !delays.valid() {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-thermal: zone {} not registered: its passive polling delay ({} ms) is above its polling delay ({} ms)",
                zone.path, delays.passive_ms, delays.polling_ms
            );
            continue;
        }
        match generic::register_zone(cap, &zone.path, warn_milli, crit_milli) {
            Ok(id) => {
                let bridged = Bridged::new(
                    zone.path.clone(),
                    id,
                    zone.processor_passive_trip_milli_c(),
                    delays,
                );
                BRIDGE.lock().push(bridged);
                narf_aml::sync::register_notify_handler(&zone.path, thermal_notify);
                newly_registered += 1;
            }
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  acpi-thermal: zone {} failed to register with the generic registry: {:?}",
                    zone.path,
                    e
                );
            }
        }
    }
    newly_registered
}

/// The generic registry's warn threshold for a zone with `trips`.
fn warn_threshold(trips: &ThermalTripPoints, crit_milli: i32) -> i32 {
    trips
        .passive_milli_c
        .or(trips.active_milli_c[0])
        .unwrap_or(crit_milli / 2)
}

/// `acpi_thermal_notify`: the firmware reports a temperature change or new
/// trip points. The AML that sent it is still running, so the zone is only
/// queued for a check (`acpi_queue_thermal_check`).
fn thermal_notify(path: &str, event: u64) {
    let trips_changed = match event {
        NOTIFY_TEMPERATURE => false,
        NOTIFY_THRESHOLDS | NOTIFY_DEVICES => true,
        _ => return,
    };
    if let Some(zone) = BRIDGE.lock().iter_mut().find(|z| z.path == path) {
        zone.trips_changed |= trips_changed;
        zone.next_check = Some(jiffies());
    }
    wake_monitor();
}

/// Queue a check of every zone (`acpi_thermal_complete`, after a resume).
/// Does not sleep.
pub fn queue_check_all() {
    for zone in BRIDGE.lock().iter_mut() {
        zone.next_check = Some(jiffies());
    }
    wake_monitor();
}

fn wake_monitor() {
    let waker = MONITOR_WAKER.lock().take();
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// `acpi_thermal_adjust_trip`: read the trip points of the zone at `index`
/// again after the firmware changed them. The critical trip stays, as there.
fn update_trips(index: usize, id: u32, zone: &ThermalZone) {
    let trips = zone.trip_points();
    let passive_trip = zone.processor_passive_trip_milli_c();
    let crit_milli = trips
        .critical_milli_c
        .or(trips.hot_milli_c)
        .unwrap_or(i32::MAX);
    let _ = generic::set_zone_warn(id, warn_threshold(&trips, crit_milli));
    with_zone(index, id, |z| {
        z.passive_trip = passive_trip;
        if passive_trip.is_none() {
            z.passive = false;
            z.processor_level = 0;
        }
    });
}

/// `thermal_zone_device_update` for the zone at `index`: read `_TMP`, push it
/// into the generic registry and decide when to look again. Returns whether
/// the registry took a reading.
fn check_zone(index: usize) -> bool {
    let (path, id, trips_changed) = {
        let mut bridge = BRIDGE.lock();
        let Some(zone) = bridge.get_mut(index) else {
            return false;
        };
        zone.next_check = None;
        let trips_changed = core::mem::take(&mut zone.trips_changed);
        (zone.path.clone(), zone.id, trips_changed)
    };
    let zone = ThermalZone { path };
    if trips_changed {
        update_trips(index, id, &zone);
    }
    match zone.temperature_c_milli() {
        Ok(milli_c) => {
            let taken = record_sample(index, milli_c);
            with_zone(index, id, |z| z.schedule(Some(milli_c)));
            taken
        }
        // No valid value, but the sensor answered: only the polling goes on.
        Err(ThermalError::SensorOffline) => {
            with_zone(index, id, |z| z.schedule(None));
            false
        }
        Err(ThermalError::MethodMissing) => {
            let mut given_up = false;
            with_zone(index, id, |z| given_up = z.schedule_recheck());
            if given_up {
                let _ = writeln!(
                    narf_console::Writer,
                    "acpi-thermal: zone {}: unable to get temperature, not checked until notified",
                    zone.path
                );
            }
            false
        }
    }
}

/// Check the zones `due` picks, then drive the processors to the highest
/// passive cooling level the zones bound to them ask for, when it changed. A
/// zone that was not read, or could not be, keeps the level it last asked for.
/// Returns the count of readings taken.
fn check_zones(due: impl Fn(&Bridged) -> bool) -> usize {
    let count = BRIDGE.lock().len();
    let mut succeeded = 0usize;
    for index in 0..count {
        let picked = BRIDGE.lock().get(index).is_some_and(&due);
        if picked && check_zone(index) {
            succeeded += 1;
        }
    }
    let level = BRIDGE
        .lock()
        .iter()
        .map(|z| z.processor_level)
        .max()
        .unwrap_or(0);
    drive_processor_passive(level);
    succeeded
}

/// Read every bridged zone now, whatever its delays. Returns the count of
/// successful samples.
///
/// Task context, no lock held: `_TMP` and the fans are AML, which may sleep,
/// and a change of the processor level is applied on every CPU before this
/// returns.
pub fn sample_all() -> usize {
    check_zones(|_| true)
}

/// The jiffy at which the next zone is due, if any is.
fn next_check() -> Option<u64> {
    BRIDGE.lock().iter().filter_map(|z| z.next_check).min()
}

/// The thermal zones' work (Linux: the `thermal_events` workqueue's
/// `poll_queue` and `acpi_thermal_pm`): check each zone when it is due and
/// sleep in between, without a timer when none is. Never returns; run it in a
/// task with its own stack.
pub async fn monitor() {
    loop {
        let now = jiffies();
        check_zones(|zone| zone.next_check.is_some_and(|at| at <= now));
        // Asked for earlier than the sleep below knows about.
        let expected = next_check();
        let asked = core::future::poll_fn(|cx| {
            *MONITOR_WAKER.lock() = Some(cx.waker().clone());
            if next_check() == expected {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        });
        match expected {
            Some(at) => {
                let mut asked = core::pin::pin!(asked);
                let mut timer = core::pin::pin!(narf_time::sleep_until_jiffies(at, 0));
                core::future::poll_fn(|cx| {
                    if asked.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(());
                    }
                    timer.as_mut().poll(cx)
                })
                .await;
            }
            None => asked.await,
        }
    }
}

#[cfg(test)]
#[doc(hidden)]
pub fn __test_clear_bridge() {
    BRIDGE.lock().clear();
    PROCESSOR_PASSIVE_LEVEL.store(0, Ordering::Release);
}

// ── Tests ───────────────────────────────────────────────────────────

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_acpi_thermal_decik_round_trip() -> TestResult {
        // 313.2 K = 40.05 C → 40_050 milli-C
        if decik_to_milli_c(3132) != 40_050 {
            return TestResult::Fail("3132 deciK should convert to 40_050 milli-C");
        }
        // 373.2 K = 100.05 C → 100_050 milli-C (typical _CRT)
        if decik_to_milli_c(3732) != 100_050 {
            return TestResult::Fail("3732 deciK should convert to 100_050 milli-C");
        }
        // 2731 deciK = 273.1 K = -0.05 C → -50 milli-C
        if decik_to_milli_c(2731) != -50 {
            return TestResult::Fail("2731 deciK should convert to -50 milli-C");
        }
        // Round-trip: milli_c → decik → milli_c. Lossy (100 milli-C
        // per deciK) but should round to within 99 milli-C.
        let m = 40_050i32;
        let back = decik_to_milli_c(milli_c_to_decik(m));
        if (back - m).abs() > 100 {
            return TestResult::Fail("milli_c round-trip drifted > 100 milli-C");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/acpi_thermal", smoke_acpi_thermal_decik_round_trip);

    /// #986: trip points declared as Name objects — the dominant
    /// real-DSDT shape (`Name (_CRT, 3732)`) — must model. Before
    /// `evaluate_object_int`, `trip_points()` read them through
    /// `evaluate_method` only, which rejects Name nodes, so the
    /// whole table came back `None` and the bridge registered the
    /// zone with crit = i32::MAX, warn = crit/2 — a loop that could
    /// never classify Warm or Critical on real firmware.
    fn smoke_acpi_thermal_name_object_trip_points() -> TestResult {
        // ThermalZone(TZ97) { Name(_CRT, 3732), Name(_PSV, 3532) },
        // hand-encoded after the platform fixtures' encoder idiom
        // (drivers/platform/src/tests.rs): ExtOpPrefix +
        // ThermalZoneOp, PkgLength (which counts its own byte),
        // \TZ97, two Name(Word) terms.
        fn name_word(seg: &[u8; 4], value: u16) -> alloc::vec::Vec<u8> {
            let mut v = alloc::vec::Vec::new();
            v.push(0x08); // NameOp
            v.extend_from_slice(seg);
            v.push(0x0B); // WordPrefix
            v.extend_from_slice(&value.to_le_bytes());
            v
        }
        let mut inside = alloc::vec::Vec::new();
        inside.extend_from_slice(&name_word(b"_CRT", 3732));
        inside.extend_from_slice(&name_word(b"_PSV", 3532));
        let mut blob = alloc::vec![
            0x5B,                         // ExtOpPrefix
            0x85,                         // ThermalZoneOp
            (1 + 5 + inside.len()) as u8, // PkgLength counts itself
            b'\\',
        ];
        blob.extend_from_slice(b"TZ97");
        blob.extend_from_slice(&inside);
        if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
            return TestResult::Fail("fixture ThermalZone parse failed");
        }
        let zone = ThermalZone {
            path: alloc::string::String::from("\\TZ97"),
        };
        let trips = zone.trip_points();
        if trips.critical_milli_c != Some(100_050) {
            return TestResult::Fail("Name(_CRT, 3732) must model as 100_050 milli-C");
        }
        if trips.passive_milli_c != Some(80_050) {
            return TestResult::Fail("Name(_PSV, 3532) must model as 80_050 milli-C");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_name_object_trip_points
    );

    fn smoke_acpi_thermal_rejects_freezing_critical_trip() -> TestResult {
        // Name(_TMP, 2732) mirrors the NUC. Add a valid passive threshold to
        // prove that rejecting its critical value preserves other cooling trips.
        for (name, critical, expected) in [
            ("TZC1", 2731u16, None),
            ("TZC2", 2732, None),
            ("TZC3", 2733, Some(150)),
        ] {
            // A Device without a thermal HID keeps these synthetic sensors
            // out of the shared kernel-test boot's thermal-zone discovery.
            let mut body = alloc::vec![0x5b, 0x82, 30, b'\\'];
            body.extend_from_slice(name.as_bytes());
            for (leaf, dk) in [(b"_TMP", 2732), (b"_CRT", critical), (b"_PSV", 3532)] {
                body.push(0x08); // NameOp
                body.extend_from_slice(leaf);
                body.push(0x0b); // WordPrefix
                body.extend_from_slice(&dk.to_le_bytes());
            }
            if narf_aml::__parse_body_for_test(&body, "\\").is_err() {
                return TestResult::Fail("could not parse thermal zone");
            }
            let zone = ThermalZone {
                path: alloc::format!("\\{name}"),
            };
            let trips = zone.trip_points();
            if zone.temperature_c_milli() != Ok(50)
                || trips.critical_milli_c != expected
                || trips.passive_milli_c != Some(80_050)
                || classify(50, &trips) != ActiveTrip::None
            {
                return TestResult::Fail("invalid _CRT must not throttle a valid sensor reading");
            }
            if critical == 2733 && classify(150, &trips) != ActiveTrip::Critical {
                return TestResult::Fail("valid _CRT above the cutoff must still act");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_rejects_freezing_critical_trip
    );

    fn smoke_acpi_thermal_classify_precedence_critical_wins() -> TestResult {
        // Trips: _CRT=100 C, _HOT=95 C, _PSV=85 C, _AC0=75 C, _AC1=65 C.
        // The classifier must report Critical when t >= _CRT, even
        // though every lower trip is also crossed.
        let mut active_milli_c = [None; 10];
        active_milli_c[0] = Some(75_000);
        active_milli_c[1] = Some(65_000);
        let trips = ThermalTripPoints {
            critical_milli_c: Some(100_000),
            hot_milli_c: Some(95_000),
            passive_milli_c: Some(85_000),
            active_milli_c,
            ..Default::default()
        };

        if classify(105_000, &trips) != ActiveTrip::Critical {
            return TestResult::Fail("105 C with _CRT=100 should be Critical");
        }
        if classify(97_000, &trips) != ActiveTrip::Hot {
            return TestResult::Fail("97 C with _HOT=95 should be Hot (not Passive/Active)");
        }
        if classify(87_000, &trips) != ActiveTrip::Passive {
            return TestResult::Fail("87 C with _PSV=85 should be Passive");
        }
        // 77 C — exceeds _AC0 (75) but not _PSV. Should pick the
        // most-aggressive crossed _ACx = _AC0.
        match classify(77_000, &trips) {
            ActiveTrip::Active(0) => {}
            other => {
                let _ = other;
                return TestResult::Fail("77 C should classify as Active(0)");
            }
        }
        // 70 C — exceeds _AC1 only.
        match classify(70_000, &trips) {
            ActiveTrip::Active(1) => {}
            _ => return TestResult::Fail("70 C should classify as Active(1)"),
        }
        // 50 C — below everything.
        if classify(50_000, &trips) != ActiveTrip::None {
            return TestResult::Fail("50 C with all trips above should be None");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_classify_precedence_critical_wins
    );

    fn smoke_acpi_thermal_classify_sparse_trips() -> TestResult {
        // Many real-world DSDTs only export _CRT + _TMP. Confirm the
        // classifier handles unbounded ranges gracefully.
        // No _HOT / _PSV / _AC*.
        let trips = ThermalTripPoints {
            critical_milli_c: Some(100_000),
            ..Default::default()
        };

        if classify(99_999, &trips) != ActiveTrip::None {
            return TestResult::Fail("99.999 C with only _CRT=100 should be None");
        }
        if classify(100_000, &trips) != ActiveTrip::Critical {
            return TestResult::Fail("100 C at _CRT boundary should be Critical");
        }
        // No trips at all → always None.
        let empty = ThermalTripPoints::default();
        if classify(150_000, &empty) != ActiveTrip::None {
            return TestResult::Fail("150 C with no trips should be None (sensor still streams)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_classify_sparse_trips
    );

    fn smoke_acpi_thermal_tmp_known_values_3531_3631() -> TestResult {
        // Renoir 4700U DSDT has _CRT = 3731 and typical idle _TMP ~3531.
        // 3531 deciK = 353.1 K = 79.95 C = 79_950 milli-C.
        if decik_to_milli_c(3531) != 79_950 {
            return TestResult::Fail("3531 deciK must map to 79_950 milli-C (~80 C)");
        }
        // 3631 deciK = 363.1 K = 89.95 C = 89_950 milli-C (~90 C).
        if decik_to_milli_c(3631) != 89_950 {
            return TestResult::Fail("3631 deciK must map to 89_950 milli-C (~90 C)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_tmp_known_values_3531_3631
    );

    fn smoke_acpi_thermal_psv_trip_passive_cooling() -> TestResult {
        // _PSV = 75 C = 75_000 milli-C. Boundary and above → Passive.
        let trips = ThermalTripPoints {
            passive_milli_c: Some(75_000),
            ..Default::default()
        };

        // Below PSV: still None.
        if classify(74_999, &trips) != ActiveTrip::None {
            return TestResult::Fail("74.999 C just below _PSV=75 should be None");
        }
        // Exactly at PSV boundary (inclusive): Passive.
        if classify(75_000, &trips) != ActiveTrip::Passive {
            return TestResult::Fail("75 C at _PSV=75 boundary must be Passive");
        }
        // Well above PSV: Passive (no CRT/HOT set).
        if classify(95_000, &trips) != ActiveTrip::Passive {
            return TestResult::Fail("95 C with only _PSV=75 must remain Passive");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_psv_trip_passive_cooling
    );

    fn smoke_acpi_thermal_acx_fan_engagement() -> TestResult {
        // _AC0 = 70 C, _AC1 = 60 C, _PSV = 80 C.
        // ACPI §11.4.5: Passive > Active; lower index is more aggressive.
        let mut active_milli_c = [None; 10];
        active_milli_c[0] = Some(70_000);
        active_milli_c[1] = Some(60_000);
        let trips = ThermalTripPoints {
            passive_milli_c: Some(80_000),
            active_milli_c,
            ..Default::default()
        };

        // 65 C: above _AC1 (60) but below _AC0 (70) → Active(1).
        match classify(65_000, &trips) {
            ActiveTrip::Active(1) => {}
            _ => return TestResult::Fail("65 C should be Active(1)"),
        }
        // 72 C: above _AC0 (70) but below _PSV (80) → Active(0).
        match classify(72_000, &trips) {
            ActiveTrip::Active(0) => {}
            _ => return TestResult::Fail("72 C should be Active(0) (not Passive yet)"),
        }
        // 82 C: above _PSV (80) → Passive wins over any Active.
        if classify(82_000, &trips) != ActiveTrip::Passive {
            return TestResult::Fail("82 C above _PSV should be Passive, not Active");
        }
        // 55 C: below all thresholds → None.
        if classify(55_000, &trips) != ActiveTrip::None {
            return TestResult::Fail("55 C below all trips should be None");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/acpi_thermal", smoke_acpi_thermal_acx_fan_engagement);

    /// `Device (\<name>) { Name (<leaf>, <word>) ... <extra> }`. A Device
    /// without a thermal HID keeps the fixture out of the shared
    /// kernel-test boot's thermal-zone discovery.
    #[cfg(feature = "wake-test")]
    fn zone_fixture(name: &[u8; 4], words: &[(&[u8; 4], u16)], extra: &[u8]) -> Vec<u8> {
        // PkgLength counts itself; one byte holds up to 63.
        let len = 1 + 5 + words.len() * 8 + extra.len();
        let mut v = alloc::vec![0x5b, 0x82, len as u8, b'\\'];
        v.extend_from_slice(name);
        for (leaf, value) in words {
            v.push(0x08); // NameOp
            v.extend_from_slice(*leaf);
            v.push(0x0b); // WordPrefix
            v.extend_from_slice(&value.to_le_bytes());
        }
        v.extend_from_slice(extra);
        v
    }

    /// `Name (_PSL, Package () { <elements> })`.
    #[cfg(feature = "wake-test")]
    fn psl(count: u8, elements: &[u8]) -> Vec<u8> {
        let mut v = alloc::vec![0x08, b'_', b'P', b'S', b'L', 0x12];
        v.push(2 + elements.len() as u8); // PkgLength counts itself
        v.push(count);
        v.extend_from_slice(elements);
        v
    }

    /// Linux `acpi_thermal_init_trip(tz, ACPI_THERMAL_TRIP_PASSIVE)`: a
    /// zone passively cools processors only when `_TC1`, `_TC2` and one
    /// of `_TFP` / `_TSP` evaluate, `_PSV` is a temperature and `_PSL`
    /// evaluates to a non-empty list of object references. A zone with
    /// `_PSV` alone (the shape of a board's placeholder zone) has no
    /// passive trip: Linux logs "_PSL evaluation failure" and throttles
    /// nothing for it.
    #[cfg(feature = "wake-test")]
    fn smoke_acpi_thermal_passive_trip_needs_psl() -> TestResult {
        // `_PSL` takes the strict evaluator, which needs the Integer width
        // a DSDT gives the namespace; a Devicetree boot has none.
        // SAFETY: serialized kernel test; no AML node or evaluation
        // outlives the scope.
        let _namespace = unsafe { narf_aml::__test_namespace_scope() };
        // 3532 deciK = 80.05 C.
        let full: [(&[u8; 4], u16); 5] = [
            (b"_TMP", 3000),
            (b"_PSV", 3532),
            (b"_TC1", 1),
            (b"_TC2", 2),
            (b"_TSP", 10),
        ];
        let reference = *b"\\TZQ0";
        let mut blob = zone_fixture(b"TZQ0", &[], &[]);
        // Everything Linux asks for.
        blob.extend_from_slice(&zone_fixture(b"TZQ1", &full, &psl(1, &reference)));
        // `_PSV` and the coefficients, nothing to throttle.
        blob.extend_from_slice(&zone_fixture(b"TZQ2", &full, &[]));
        // An empty `_PSL`.
        blob.extend_from_slice(&zone_fixture(b"TZQ3", &full, &psl(0, &[])));
        // A `_PSL` whose element is not a reference.
        blob.extend_from_slice(&zone_fixture(b"TZQ4", &full, &psl(1, &[0x0a, 5])));
        // No `_TC1`.
        blob.extend_from_slice(&zone_fixture(
            b"TZQ5",
            &[full[0], full[1], full[3], full[4]],
            &psl(1, &reference),
        ));
        // `_TFP` in place of `_TSP`.
        blob.extend_from_slice(&zone_fixture(
            b"TZQ6",
            &[full[0], full[1], full[2], full[3], (b"_TFP", 100)],
            &psl(1, &reference),
        ));
        // Neither `_TFP` nor `_TSP`.
        blob.extend_from_slice(&zone_fixture(b"TZQ7", &full[..4], &psl(1, &reference)));
        // No `_PSV`.
        blob.extend_from_slice(&zone_fixture(
            b"TZQ8",
            &[full[0], full[2], full[3], full[4]],
            &psl(1, &reference),
        ));
        if narf_aml::__parse_body_for_test(&blob, "\\").is_err() {
            return TestResult::Fail("fixture AML parse failed");
        }
        let zone = |name: &str| ThermalZone {
            path: alloc::format!("\\{name}"),
        };
        if zone("TZQ1").passive_cooling_list().processors != ["\\TZQ0"] {
            return TestResult::Fail("_PSL must list the referenced device's path");
        }
        for (name, want) in [
            ("TZQ1", Some(80_050)),
            ("TZQ2", None),
            ("TZQ3", None),
            ("TZQ4", None),
            ("TZQ5", None),
            ("TZQ6", Some(80_050)),
            ("TZQ7", None),
            ("TZQ8", None),
        ] {
            if zone(name).processor_passive_trip_milli_c() != want {
                return TestResult::Fail("passive trip validity differs from Linux");
            }
        }
        for name in ["TZQ2", "TZQ3", "TZQ4"] {
            if !zone(name).passive_cooling_list().processors.is_empty() {
                return TestResult::Fail("a failed _PSL evaluation must list nothing");
            }
        }
        // The generic trip table still reports `_PSV` for such a zone.
        if zone("TZQ2").trip_points().passive_milli_c != Some(80_050) {
            return TestResult::Fail("_PSV itself must still read");
        }
        TestResult::Pass
    }
    #[cfg(feature = "wake-test")]
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_passive_trip_needs_psl
    );

    /// Processors are throttled by the zones bound to them and by no
    /// other. A placeholder zone that reads its own `_PSV` (16.85 C on
    /// the board this was found on) sits in its warn band for ever; it
    /// lists no processor, so the processors' level stays 0. A bound zone
    /// drives 128 above its passive trip, 255 at critical, and releases.
    fn processor_cooling_follows_bound_zones() -> Result<(), &'static str> {
        let cap = crate::bootstrap_thermal_authority();
        let placeholder = generic::register_zone(&cap, "\\TZR0", 16_850, 20_850)
            .map_err(|_| "zone registration")?;
        let cpu_zone = generic::register_zone(&cap, "\\TZR1", 80_000, 100_000)
            .map_err(|_| "zone registration")?;
        // The paths name no AML object: `sample_all` reads no `_TMP`, and
        // each zone keeps the level its last reading asked for.
        *BRIDGE.lock() = alloc::vec![
            Bridged::new(String::from("\\TZR0"), placeholder, None, Delays::default(),),
            Bridged::new(
                String::from("\\TZR1"),
                cpu_zone,
                Some(80_000),
                Delays::default(),
            ),
        ];
        let reading = |index: usize, milli_c: i32| {
            let taken = record_sample(index, milli_c);
            sample_all();
            taken
        };
        #[cfg(target_arch = "x86_64")]
        let ceiling = || crate::cpufreq::thermal_limit_permille();
        #[cfg(not(target_arch = "x86_64"))]
        let ceiling = || match processor_passive_level() {
            0 => 1000,
            255 => 0,
            _ => 499,
        };
        if !reading(0, 16_850) || generic::current_cooling_level() != Some(128) {
            return Err("the placeholder zone must sit in its warn band");
        }
        if !reading(1, 40_000) || processor_passive_level() != 0 || ceiling() != 1000 {
            return Err("a zone that lists no processor must not throttle any");
        }
        if !reading(1, 85_000) || processor_passive_level() != 128 || ceiling() != 499 {
            return Err("a bound zone above its passive trip must throttle processors");
        }
        if !reading(1, 105_000) || processor_passive_level() != 255 || ceiling() != 0 {
            return Err("a bound zone at critical must floor the processors");
        }
        if !reading(0, 16_850) || processor_passive_level() != 255 {
            return Err("an unbound zone's reading must not release the processors");
        }
        if !reading(1, 40_000) || processor_passive_level() != 0 || ceiling() != 1000 {
            return Err("a bound zone back to normal must release the processors");
        }
        Ok(())
    }

    fn smoke_acpi_thermal_processor_cooling_follows_bound_zones() -> TestResult {
        let saved = core::mem::take(&mut *BRIDGE.lock());
        generic::__test_reset();
        generic::init();
        // Start from released processors, whatever ran before.
        PROCESSOR_PASSIVE_LEVEL.store(u8::MAX, Ordering::Release);
        drive_processor_passive(0);
        let r = processor_cooling_follows_bound_zones();
        *BRIDGE.lock() = AVec::new();
        drive_processor_passive(0);
        generic::__test_reset();
        *BRIDGE.lock() = saved;
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_processor_cooling_follows_bound_zones
    );

    /// Run `f` on an empty bridge and a fresh registry; both are put back.
    fn with_empty_bridge(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
        let saved = core::mem::take(&mut *BRIDGE.lock());
        generic::__test_reset();
        generic::init();
        let r = f();
        *BRIDGE.lock() = saved;
        generic::__test_reset();
        match r {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }

    /// The firmware's delays decide when a zone is read again
    /// (`monitor_thermal_zone`): `_TZP`, above the passive trip `_TSP`, and
    /// never without them.
    fn smoke_acpi_thermal_polls_only_at_firmware_rates() -> TestResult {
        let zone = |polling_ms, passive_ms| {
            let mut z = Bridged::new(
                String::from("\\TZS0"),
                0,
                Some(80_000),
                Delays {
                    polling_ms,
                    passive_ms,
                },
            );
            z.next_check = None;
            z
        };
        let due_in = |z: &Bridged, now: u64| z.next_check.map(|at| at.saturating_sub(now));

        let mut unpolled = zone(0, 0);
        unpolled.schedule(Some(40_000));
        unpolled.schedule(Some(90_000));
        if unpolled.next_check.is_some() {
            return TestResult::Fail("a zone without _TZP and _TSP must not be polled");
        }
        let mut z = zone(0, 500);
        z.schedule(Some(40_000));
        if z.next_check.is_some() {
            return TestResult::Fail("_TSP applies only above the passive trip");
        }
        let now = jiffies();
        z.schedule(Some(80_000));
        if !due_in(&z, now).is_some_and(|d| (HZ / 2..HZ).contains(&d)) {
            return TestResult::Fail("a zone at its passive trip must be polled every _TSP");
        }
        // Rounded to a whole second, as every delay above one.
        let mut z = zone(30_000, 500);
        let now = jiffies();
        z.schedule(Some(40_000));
        if !due_in(&z, now).is_some_and(|d| (28 * HZ..33 * HZ).contains(&d)) {
            return TestResult::Fail("a zone must be polled every _TZP");
        }
        // A check asked for while the zone was read is not put off.
        z.next_check = Some(now);
        z.schedule(Some(40_000));
        if z.next_check != Some(now) {
            return TestResult::Fail("a queued check must survive the next poll's timer");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_polls_only_at_firmware_rates
    );

    /// `thermal_zone_recheck`: a `_TMP` that keeps failing is tried again
    /// after growing delays and then given up.
    fn smoke_acpi_thermal_failed_read_backs_off() -> TestResult {
        let mut z = Bridged::new(String::from("\\TZS1"), 0, None, Delays::default());
        let mut last = 0;
        for _ in 0..64 {
            z.next_check = None;
            let delay = z.recheck_delay;
            if z.schedule_recheck() {
                if z.next_check.is_some() || z.recheck_delay != RECHECK_DELAY {
                    return TestResult::Fail("a zone given up must wait for the firmware");
                }
                return if last > 60 * HZ {
                    TestResult::Pass
                } else {
                    TestResult::Fail("a failing zone was given up too early")
                };
            }
            if delay <= last || z.next_check.is_none() {
                return TestResult::Fail("the delay of a failing zone must grow");
            }
            last = delay;
        }
        TestResult::Fail("a zone that never answers must be given up")
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_failed_read_backs_off
    );

    /// `acpi_thermal_notify` queues a check of the zone it names, and of no
    /// other; new trip points are read again with it.
    fn notify_queues_a_check() -> Result<(), &'static str> {
        let idle = |path: &str| {
            let mut z = Bridged::new(String::from(path), 0, None, Delays::default());
            z.next_check = None;
            z
        };
        *BRIDGE.lock() = alloc::vec![idle("\\TZN0"), idle("\\TZN1")];
        let queued = || {
            BRIDGE
                .lock()
                .iter()
                .map(|z| (z.next_check.is_some(), z.trips_changed))
                .collect::<AVec<_>>()
        };
        thermal_notify("\\TZN1", 0x42);
        if queued() != [(false, false), (false, false)] {
            return Err("an unknown notification must be ignored");
        }
        thermal_notify("\\TZN1", NOTIFY_TEMPERATURE);
        if queued() != [(false, false), (true, false)] {
            return Err("a temperature notification must queue its zone's check");
        }
        thermal_notify("\\TZN0", NOTIFY_THRESHOLDS);
        if queued() != [(true, true), (true, false)] {
            return Err("a threshold notification must have the trips read again");
        }
        // Neither path names an AML object: both checks run and are used up,
        // and the failed `_TMP` of each is tried again.
        if check_zones(|z| z.next_check.is_some()) != 0 {
            return Err("a zone without _TMP gave a reading");
        }
        if queued() != [(true, false), (true, false)] {
            return Err("a check must take its request");
        }
        Ok(())
    }

    fn smoke_acpi_thermal_notify_queues_a_check() -> TestResult {
        with_empty_bridge(notify_queues_a_check)
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_notify_queues_a_check
    );

    /// A crossing drives the fans, whose AML may sleep: with the interrupts of
    /// the caller and with no lock of the bridge or of the registry held.
    fn crossing_drives_without_locks() -> Result<(), &'static str> {
        use core::sync::atomic::AtomicU32;

        const REGISTRY_FREE: u32 = 1;
        const BRIDGE_FREE: u32 = 2;
        const SAME_INTERRUPTS: u32 = 4;
        #[derive(Debug)]
        struct Probe {
            interrupts: bool,
            seen: AtomicU32,
        }
        impl generic::CoolingDevice for Probe {
            fn name(&self) -> &'static str {
                "probe"
            }
            fn set_level(&self, _level: u8) {
                let mut seen = 0;
                if !generic::__test_registry_locked() {
                    seen |= REGISTRY_FREE;
                }
                if BRIDGE.try_lock().is_some() {
                    seen |= BRIDGE_FREE;
                }
                if narf_arch::interrupts_enabled() == self.interrupts {
                    seen |= SAME_INTERRUPTS;
                }
                self.seen.store(seen, Ordering::Release);
            }
        }
        let cap = crate::bootstrap_thermal_authority();
        let probe = alloc::sync::Arc::new(Probe {
            interrupts: narf_arch::interrupts_enabled(),
            seen: AtomicU32::new(0),
        });
        generic::register_cooling_device(&cap, probe.clone()).map_err(|_| "device registration")?;
        let id = generic::register_zone(&cap, "\\TZL0", 70_000, 90_000)
            .map_err(|_| "zone registration")?;
        *BRIDGE.lock() = alloc::vec![Bridged::new(
            String::from("\\TZL0"),
            id,
            None,
            Delays::default(),
        )];
        if !record_sample(0, 75_000) || generic::current_cooling_level() != Some(128) {
            return Err("the crossing was not recorded");
        }
        if probe.seen.load(Ordering::Acquire) != REGISTRY_FREE | BRIDGE_FREE | SAME_INTERRUPTS {
            return Err("a cooling device was driven under a lock or with interrupts masked");
        }
        Ok(())
    }

    fn smoke_acpi_thermal_crossing_drives_without_locks() -> TestResult {
        with_empty_bridge(crossing_drives_without_locks)
    }
    kernel_test_in!(
        "power/acpi_thermal",
        smoke_acpi_thermal_crossing_drives_without_locks
    );
}
