// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Alexey Starikovskiy <astarikovskiy@suse.de>
// Copyright (C) 2004-2007 Vladimir Lebedev <vladimir.p.lebedev@intel.com>
// Copyright (C) 2001, 2002 Andy Grover <andrew.grover@intel.com>
// Copyright (C) 2001, 2002 Paul Diefenbaugh <paul.s.diefenbaugh@intel.com>
// Linux sources for portions of this file:
// - drivers/acpi/battery.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/acpi/battery.c
//   Original authors: Alexey Starikovskiy, Vladimir Lebedev, Andy Grover, Paul Diefenbaugh
// - drivers/acpi/ac.c (battery -> AC re-read, see `battery_notify`)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/acpi/ac.c
//   Original authors: Andy Grover, Paul Diefenbaugh
// Linux kernel credits: see LICENSES.md.

//! ACPI Control Method Battery (`PNP0C0A`) — typed `_BIX` + `_BST` view.
//!
//! Spec: ACPI 6.5 §10.2 Control Method Batteries.
//!   <https://uefi.org/specs/ACPI/>
//!
//! Adapted from `drivers/acpi/battery.c` (Linux, GPL-2.0-or-later).
//! NARF is GPL-2.0-or-later since 2026-05-20, so direct adaptation is
//! permitted; field naming follows the ACPI 6.5 spec, not Linux's
//! shorter-but-cryptic internal names.
//!
//! This module is the typed, ACPI-spec-aligned view of one or more
//! batteries. The legacy `drivers/platform/src/battery.rs` wraps the
//! same `_BST` polling logic into a `PowerSource` trait object for
//! `power::list_sources`; this one returns a `BatteryDevice` with
//! `info()` / `status()` accessors that decode the full `_BIX` /
//! `_BST` package shape — `power_unit`, `cycle_count`,
//! `design_voltage`, all of it.
//!
//! # Hard rules
//! - **`_BIX` first, `_BIF` fallback (Linux order).** `_BIX` (ACPI
//!   4.0+, §10.2.2.2) is the modern shape and is tried first, but
//!   firmware that only ships `_BIF` (§10.2.2.1) still yields a
//!   full `BatteryInfo` — the `_BIF` fields map onto the `_BIX`
//!   shape (granularity 1/2 come from `_BIF` fields 7/8, which
//!   `_BIF` does carry) with the genuinely `_BIX`-only fields
//!   (`cycle_count`, measurement accuracy, sampling / averaging
//!   times) marked unknown, exactly as Linux does in
//!   `acpi_battery_get_info()` (`drivers/acpi/battery.c:582-672`,
//!   "The _BIX method is broken, using _BIF"). The fallback also
//!   triggers when `_BIX` is present but malformed, not just when
//!   it is missing: a missing method and a malformed return are
//!   distinct errors (`MethodMissing` vs `NotAPackage` /
//!   `PackageTooShort` / `EvalFailed`), and `info_with_source()`
//!   reports which method supplied the info. This is the one
//!   canonical info path — the sysfs bridge, the platform
//!   `PowerSource` driver, and the fused power-service snapshot
//!   all read through `BatteryDevice::info()`, so the surfaces
//!   can no longer disagree about which method a battery has.
//!   (Refs #2725; the old hard cutover — "No `_BIF` fallback" —
//!   is gone.)
//! - **EC timeouts are their own error.** Some platforms put battery
//!   telemetry in EC space. A `_BST` / `_BIX` / `_BIF` / `_STA` / `_BTP`
//!   whose EC transaction times out fails with `Timeout` — distinct
//!   from a missing method (`MethodMissing`), a broken one
//!   (`EvalFailed`), a malformed return (`NotAPackage` /
//!   `PackageTooShort` / `InvalidField`) and an empty slot
//!   (`NotPresent`) — and only `Timeout` is transient: callers keep
//!   their last good reading across it, as Linux's
//!   `acpi_battery_update` keeps the old state (Refs #2745). Tests
//!   don't depend on the live EC.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/battery.c::{acpi_battery_get_info,acpi_battery_get_state,
//! acpi_battery_get_property} for package fields, unknown sentinels and units.
//! Existing Linux adaptation attribution above is retained.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use narf_aml::eval::{evaluate_method, evaluate_method_value};
use narf_aml::{find_all_devices_by_hid, AmlError, Value};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

// ── Notify fan-out ─────────────────────────────────────────────────

/// Battery notification events. Values mirror the ACPI notify codes.
///
/// Spec: ACPI 6.5 §10.2 — Notify(battery, 0x80) = "battery status
/// changed" (new `_BST`), Notify(battery, 0x81) = "battery info
/// changed" (new `_BIX`). The `_BTP` trip-point fires its own 0x80
/// but in a distinct context tracked by `CapacityLow`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BatteryTripEvent {
    /// Notify code 0x80: battery status changed (new `_BST` available).
    StatusChanged,
    /// Notify code 0x81: battery info changed (new `_BIX`; e.g. new
    /// battery inserted or design-capacity recalibrated).
    InfoChanged,
    /// `_BTP` trip point crossed — remaining capacity dropped below
    /// the programmed threshold.
    CapacityLow,
}

type BatterySubscriber = Box<dyn Fn(&BatteryTripEvent) + Send + Sync + 'static>;

static BATTERY_SUBS: IrqSafeSpinLock<TcbVec<BatterySubscriber>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Register a callback for battery trip events. Called from the
/// ACPI notify dispatcher (0x80/0x81) and from `_BTP` expiry.
///
/// All registered callbacks run synchronously on the notify/SCI thread
/// — keep them short and non-blocking.
pub fn subscribe<F>(cb: F)
where
    F: Fn(&BatteryTripEvent) + Send + Sync + 'static,
{
    BATTERY_SUBS.lock().push(narf_lib::sync::shared_box(cb));
}

/// Number of registered battery subscribers (debug helper).
pub fn subscriber_count() -> usize {
    BATTERY_SUBS.lock().len()
}

/// Fan out a raw ACPI Notify code to all registered subscribers.
/// 0x80 → `StatusChanged`, 0x81 → `InfoChanged`, other → `CapacityLow`.
pub fn notify(code: u8) {
    let ev = match code {
        0x80 => BatteryTripEvent::StatusChanged,
        0x81 => BatteryTripEvent::InfoChanged,
        _ => BatteryTripEvent::CapacityLow,
    };
    let subs = BATTERY_SUBS.lock();
    for cb in subs.iter() {
        cb(&ev);
    }
}

/// AML `Notify(<battery>, value)` — typically raised from an EC `_Qxx`
/// query method — lands here. Adapted from Linux `acpi_battery_notify` /
/// `acpi_battery_notify_work` (drivers/acpi/battery.c, v7.4-rc5): every
/// notify refreshes `_BST`, and only `ACPI_BATTERY_NOTIFY_INFO` (0x81)
/// also re-reads `_BIX`. Linux's 10 ms notification merging is not
/// reproduced; subscribers see one event per notify. For a status
/// notify (0x80) the AC adapter is re-read and notified on a genuine
/// change, as `acpi_ac_battery_notify` (drivers/acpi/ac.c) does.
fn battery_notify(_target: &str, value: u64) {
    if value == 0x81 {
        notify(0x81);
    } else {
        notify(0x80);
    }
    if value == 0x80 {
        crate::ac::battery_notified();
    }
}

/// Route ACPI `Notify` on every battery ([`BATTERY_HIDS`]) to the battery
/// fan-out, so EC `_Qxx` events reach the sysfs bridge's uevent path and
/// every other [`subscribe`]r. Returns how many batteries were wired.
/// Call once, after the namespace is loaded.
pub fn install_notify_handlers() -> usize {
    let batteries = enumerate();
    for battery in &batteries {
        narf_aml::sync::register_notify_handler(&battery.path, battery_notify);
    }
    batteries.len()
}

/// Convenience: directly signal a capacity-low trip (from `_BTP`
/// polling logic or firmware event).
pub fn notify_capacity_low() {
    let ev = BatteryTripEvent::CapacityLow;
    let subs = BATTERY_SUBS.lock();
    for cb in subs.iter() {
        cb(&ev);
    }
}

/// Reset subscribers — test helper only.
#[doc(hidden)]
pub fn __reset_for_test() {
    BATTERY_SUBS.lock().clear();
}

/// One PNP0C0A battery device. Cheap to clone (just a path string).
#[derive(Clone, Debug)]
pub struct BatteryDevice {
    /// Fully-qualified namespace path, e.g. `"\\_SB.PCI0.LPC0.EC0.BAT0"`.
    /// `_BIX` / `_BIF` / `_BST` are evaluated against
    /// `<path>._BIX` / `<path>._BIF` / `<path>._BST`.
    pub path: String,
}

/// `_BIX` (Battery Information Extended) decoded fields.
///
/// Spec: ACPI 6.5 §10.2.2.2. The package has 20 entries
/// (indices 0..=19); this struct exposes the ones drivers and
/// userspace actually consume. A `_BIF`-sourced `BatteryInfo`
/// (see [`BatteryDevice::info`]) carries the same shape with the
/// `_BIX`-only fields marked unknown (`0xFFFF_FFFF`, `revision`
/// 0), as Linux does. Fields whose interpretation depends on
/// `power_unit` (mA-vs-mW vs mAh-vs-mWh) are not unit-converted here
/// — the caller decides. `mAh` / `mA` when `power_unit == 1`,
/// `mWh` / `mW` when `power_unit == 0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatteryInfo {
    /// Revision (field 0). Revision 0 has 20 fields; revision 1
    /// appends battery-swapping capability. Preserve the revision
    /// and tolerate trailing fields beyond the shared 20-field prefix.
    pub revision: u64,
    /// Field 1: 0 = mW / mWh (default), 1 = mA / mAh.
    pub power_unit: u64,
    /// Field 2: design capacity. Unit per `power_unit`.
    pub design_capacity: u64,
    /// Field 3: last full charge capacity. Drops over the battery's
    /// life as the cell wears out.
    pub last_full_charge: u64,
    /// Field 4: battery technology — 0 = primary (non-rechargeable),
    /// 1 = secondary (rechargeable). Laptops always = 1.
    pub technology: u64,
    /// Field 5: design voltage in mV.
    pub design_voltage: u64,
    /// Field 6: design capacity of warning. Threshold below which the
    /// OS should warn the user.
    pub design_capacity_warning: u64,
    /// Field 7: design capacity of low. Threshold below which the
    /// OS should suspend or shut down.
    pub design_capacity_low: u64,
    /// Field 8: cycle count. 0xFFFF_FFFF = unknown.
    pub cycle_count: u64,
    /// Field 9: measurement accuracy in thousandths of a percent
    /// (e.g. 80000 = 80.000% confidence). Most firmware reports
    /// 80000 or leaves it unknown.
    pub measurement_accuracy: u64,
    /// Field 10: max sampling time in ms (worst-case `_BST` latency).
    pub max_sampling_time_ms: u64,
    /// Field 11: min sampling time in ms.
    pub min_sampling_time_ms: u64,
    /// Field 12: max averaging interval in ms.
    pub max_averaging_interval_ms: u64,
    /// Field 13: min averaging interval in ms.
    pub min_averaging_interval_ms: u64,
    /// Field 14: capacity granularity 1 (warning..low band).
    pub capacity_granularity_1: u64,
    /// Field 15: capacity granularity 2 (low..full band).
    pub capacity_granularity_2: u64,
    /// Field 16: model number (string).
    pub model_number: String,
    /// Field 17: serial number (string).
    pub serial_number: String,
    /// Field 18: battery type (chemistry, e.g. `"LIon"`).
    pub battery_type: String,
    /// Field 19: OEM info (string).
    pub oem_info: String,
}

/// `_BST` field 0: Battery State bits per ACPI 6.5 §10.2.2.6.
/// `discharging | charging` is mutually exclusive (per spec), but
/// some firmware mis-reports both during a transition. The Linux sysfs
/// bridge follows Linux's discharge-first status selection.
///
/// Hand-rolled rather than via `bitflags!` because the workspace
/// doesn't pull `bitflags` and one tiny u8 isn't worth a new crate
/// dep.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BatteryStateBits(pub u8);

impl BatteryStateBits {
    /// Bit 0: battery is currently discharging into the system.
    pub const DISCHARGING: BatteryStateBits = BatteryStateBits(1 << 0);
    /// Bit 1: battery is currently being charged.
    pub const CHARGING: BatteryStateBits = BatteryStateBits(1 << 1);
    /// Bit 2: battery is in a critically low state — the firmware is
    /// signalling the OS to suspend or shut down.
    pub const CRITICAL: BatteryStateBits = BatteryStateBits(1 << 2);

    /// Bit 3: firmware is limiting charging (ACPI revision 6+).
    pub const CHARGE_LIMITING: BatteryStateBits = BatteryStateBits(1 << 3);

    /// Mask of bits we model. Higher bits are reserved; truncate so
    /// buggy firmware that scribbles in the upper bits doesn't leak
    /// into our state.
    pub const KNOWN_MASK: u8 = 0b1111;

    /// Construct from raw `_BST` field 0, masking off reserved bits.
    #[inline]
    pub const fn from_bits_truncate(raw: u64) -> Self {
        BatteryStateBits((raw as u8) & Self::KNOWN_MASK)
    }

    /// Bitwise AND check.
    #[inline]
    pub const fn contains(self, other: BatteryStateBits) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// `_BST` (Battery Status) decoded fields. Spec: ACPI 6.5 §10.2.2.6.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BatteryStatus {
    /// State bits — see [`BatteryStateBits`].
    pub state: BatteryStateBits,
    /// Present rate. Unit per `_BIX.power_unit`: mA (`power_unit ==
    /// 1`) or mW (`power_unit == 0`). 0xFFFF_FFFF = unknown.
    pub present_rate: u64,
    /// Remaining capacity. Unit per `_BIX.power_unit`: mAh or mWh.
    pub remaining_capacity: u64,
    /// Present voltage in mV. 0xFFFF_FFFF = unknown.
    pub present_voltage: u64,
}

/// Errors from `_BIX` / `_BIF` / `_BST` evaluation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BatteryError {
    /// `_BIX` or `_BST` returned something other than `Package`.
    NotAPackage,
    /// Package is too short for the field we're decoding.
    PackageTooShort,
    /// Method is missing from the namespace (e.g. firmware exposes
    /// neither `_BIX` nor `_BIF` for this device).
    MethodMissing,
    /// The method exists but evaluating it failed for a reason
    /// other than absence — EC / opregion field error, no return
    /// value, unsupported opcode, recursion budget, and the like.
    /// Distinct from `MethodMissing` on purpose: a present-but-
    /// broken `_BIX` must be distinguishable from a missing one
    /// (Refs #2725; the old code collapsed every AML error into
    /// `MethodMissing`, which also hid the fallback trigger).
    EvalFailed,
    /// A mandatory integer has the wrong type or an unsupported unit.
    InvalidField,
    /// An EC/OpRegion access timed out ([`AmlError::Timeout`], ACPICA
    /// `AE_TIME`), or another evaluation held the interpreter past its
    /// wait deadline ([`AmlError::InterpreterTimeout`]). This is
    /// transient: the method and the battery are fine and the next
    /// read may succeed, so callers keep their last good reading
    /// (Linux `acpi_battery_update` returns the error and keeps the
    /// old state, drivers/acpi/battery.c). See [`Self::is_transient`].
    Timeout,
    /// `_STA` reports no battery installed in the slot (bit 4 clear):
    /// there is nothing to read, as opposed to a method that is
    /// missing or broken.
    NotPresent,
}

impl BatteryError {
    /// Whether a later read may succeed with nothing else changing —
    /// an EC or interpreter-contention timeout. A caller holding a previous
    /// good reading keeps it across a transient error and drops it on any other
    /// (missing method, malformed return, battery removed).
    pub const fn is_transient(self) -> bool {
        matches!(self, Self::Timeout)
    }

    /// Classify a failed AML evaluation of a battery method: absent
    /// (`MethodMissing`), timed out (`Timeout`), or present but
    /// broken (`EvalFailed`). Execution-budget exhaustion remains a firmware
    /// failure, not a retryable contention timeout. Malformed returns are
    /// classified by the decoders instead.
    pub fn from_aml(error: AmlError) -> Self {
        match error {
            AmlError::MethodNotFound => Self::MethodMissing,
            AmlError::Timeout | AmlError::InterpreterTimeout => Self::Timeout,
            _ => Self::EvalFailed,
        }
    }
}

/// Which ACPI method supplied a [`BatteryInfo`].
///
/// The shared info path tries `_BIX` first and falls back to
/// `_BIF` (Linux order, `drivers/acpi/battery.c:582-672`); the
/// source is observable so callers — and tests — can tell a
/// `_BIF`-only firmware from a `_BIX` one without re-evaluating.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BatteryInfoSource {
    /// `_BIX` (ACPI 6.5 §10.2.2.2), the preferred shape.
    Bix,
    /// `_BIF` (ACPI 6.5 §10.2.2.1) fallback; `_BIX`-only fields
    /// in the returned info are marked unknown.
    Bif,
}

impl BatteryDevice {
    /// Evaluate one info method (`._BIX` or `._BIF`) and return its
    /// raw package value. A missing method maps to
    /// `MethodMissing`, an EC timeout to `Timeout`, and any other
    /// evaluation failure to `EvalFailed`, so the three stay
    /// distinguishable (see [`BatteryError::from_aml`]).
    fn eval_info_method(&self, method: &str) -> Result<Value, BatteryError> {
        let mut path = self.path.clone();
        path.push_str(method);
        // The method must return a Package: a void method fails
        // closed with `NoReturnValue` instead of reading as a
        // fabricated zero (then a bogus decode).
        evaluate_method_value(&path, &[]).map_err(BatteryError::from_aml)
    }

    /// Try `_BIX` only (no fallback). `Ok` on a well-formed
    /// package; `Err` distinguishes missing (`MethodMissing`),
    /// present-but-broken evaluation (`EvalFailed`), and a
    /// malformed return (`NotAPackage` / `PackageTooShort`).
    ///
    /// On a platform the battery DMI table marks as shipping a `_BIX`
    /// without its revision field (Linux `battery_bix_broken_package`,
    /// [`crate::battery_quirks::BatteryQuirkPlatform::bix_broken_package`])
    /// the package is decoded one field over.
    fn try_bix(&self) -> Result<BatteryInfo, BatteryError> {
        let value = self.eval_info_method("._BIX")?;
        if crate::battery_quirks::BatteryQuirkPlatform::boot().bix_broken_package() {
            return decode_bix_without_revision(&value);
        }
        decode_bix(&value)
    }

    /// Try `_BIF` only (no fallback), mapping its 13 fields onto
    /// the `_BIX` shape. Same error taxonomy as [`Self::try_bix`].
    fn try_bif(&self) -> Result<BatteryInfo, BatteryError> {
        decode_bif(&self.eval_info_method("._BIF")?)
    }

    /// Evaluate `<path>._BIX`, falling back to `<path>._BIF`
    /// when `_BIX` is missing *or* present-but-broken — Linux
    /// order (`drivers/acpi/battery.c:582-672`, "The _BIX method
    /// is broken, using _BIF"). Returns the info together with
    /// the method that supplied it.
    ///
    /// When both methods fail, the returned error is the more
    /// informative of the two: a broken `_BIX` (decode / eval
    /// failure) wins over a merely-missing `_BIF`, and a broken
    /// `_BIF` wins when `_BIX` was simply absent; both missing
    /// is `MethodMissing`. No values are fabricated — a battery
    /// with neither method is an error, never a zeroed info.
    pub fn info_with_source(&self) -> Result<(BatteryInfo, BatteryInfoSource), BatteryError> {
        resolve_info(self.try_bix(), || self.try_bif())
    }

    /// Evaluate `<path>._BIX` with `_BIF` fallback (see
    /// [`Self::info_with_source`]). This is the one canonical
    /// info path: the sysfs bridge, the platform `PowerSource`
    /// driver, and the fused power-service snapshot all read
    /// through here, so the surfaces cannot disagree about
    /// which method supplies a battery's info.
    pub fn info(&self) -> Result<BatteryInfo, BatteryError> {
        self.info_with_source().map(|(info, _)| info)
    }

    /// ACPI battery presence is `_STA` bit 4, distinct from device presence
    /// (bit 0). An evaluation error must not fabricate an installed battery;
    /// a timed-out `_STA` is `Timeout`, every other failure `EvalFailed`.
    pub fn present(&self) -> Result<bool, BatteryError> {
        narf_aml::device_status(&self.path)
            .map(|status| status & 0x10 != 0)
            .map_err(|error| match error {
                AmlError::Timeout => BatteryError::Timeout,
                _ => BatteryError::EvalFailed,
            })
    }

    /// Evaluate `<path>._BST` and decode the 4-tuple.
    pub fn status(&self) -> Result<BatteryStatus, BatteryError> {
        let mut method = self.path.clone();
        method.push_str("._BST");
        // `_BST` must return a 4-tuple: a void method fails closed
        // instead of reading as a fabricated zero (dead battery).
        let v = evaluate_method_value(&method, &[]).map_err(BatteryError::from_aml)?;
        decode_bst(&v)
    }

    /// Set the `_BTP` (Battery Trip Point) to `capacity`. Firmware fires
    /// Notify(battery, 0x80) when `remaining_capacity` crosses this value.
    ///
    /// Spec: ACPI 6.5 §10.2.2.7 `_BTP(TripPoint)`. Pass 0 to disable the
    /// trip point. The argument is in the same unit as `_BST.remaining_capacity`
    /// (mAh or mWh depending on `_BIX.power_unit`). Returns `MethodMissing`
    /// on firmware that doesn't implement `_BTP` (desktops; some embedded
    /// platforms), `Timeout` when the EC write timed out, and `EvalFailed`
    /// when the method exists but failed.
    pub fn set_trip(&self, capacity: u64) -> Result<(), BatteryError> {
        let mut method = self.path.clone();
        method.push_str("._BTP");
        evaluate_method(&method, &[Value::Integer(capacity)])
            .map(|_| ())
            .map_err(BatteryError::from_aml)
    }
}

/// ACPI IDs the battery driver binds, as Linux `battery_device_ids`
/// (drivers/acpi/battery.c): the Control Method Battery, and the
/// Microsoft Surface Go 3 battery, whose `_HID` is `MSHW0146`.
pub const BATTERY_HIDS: &[&str] = &["PNP0C0A", "MSHW0146"];

/// Enumerate every battery device ([`BATTERY_HIDS`]) in the AML
/// namespace. Empty on platforms with no batteries (desktop, VM).
pub fn enumerate() -> Vec<BatteryDevice> {
    BATTERY_HIDS
        .iter()
        .flat_map(|&hid| find_all_devices_by_hid(hid))
        .map(|n| BatteryDevice {
            path: n.path.to_string(),
        })
        .collect()
}

/// Pure `_BIX`-first / `_BIF`-fallback selection over
/// already-attempted reads, so the fallback contract is testable
/// without a live AML namespace: `bix` is the `_BIX` attempt,
/// `bif` is evaluated lazily and only when `_BIX` failed.
///
/// Error precedence when both fail: a broken `_BIX` (anything
/// other than `MethodMissing`) is the diagnostic that wins — the
/// firmware *has* a `_BIX` and it is unusable; a missing `_BIX`
/// defers to the `_BIF` error instead, so a broken `_BIF` on a
/// `_BIF`-only firmware is not hidden behind `MethodMissing`. A
/// timed-out `_BIF` is reported as such even behind a broken `_BIX`:
/// the fallback read may succeed next time, so the failure is
/// transient (#2745). A timed-out `_BIX` still falls back to `_BIF`,
/// as Linux falls back on any `_BIX` evaluation failure.
fn resolve_info(
    bix: Result<BatteryInfo, BatteryError>,
    bif: impl FnOnce() -> Result<BatteryInfo, BatteryError>,
) -> Result<(BatteryInfo, BatteryInfoSource), BatteryError> {
    match bix {
        Ok(info) => Ok((info, BatteryInfoSource::Bix)),
        Err(bix_err) => match bif() {
            Ok(info) => Ok((info, BatteryInfoSource::Bif)),
            Err(bif_err) => Err(
                if bix_err == BatteryError::MethodMissing || bif_err.is_transient() {
                    bif_err
                } else {
                    bix_err
                },
            ),
        },
    }
}

/// Extract a string field from a package element, tolerating the
/// Buffer form some firmware uses for the string fields: raw
/// null-terminated buffers, trailing NUL dropped, invalid UTF-8
/// read as empty. Any other shape reads as empty.
fn package_string(pkg: &[Value], idx: usize) -> String {
    match &pkg[idx] {
        Value::String(s) => s.to_string(),
        Value::Buffer(b) => {
            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            core::str::from_utf8(&b[..end])
                .map(String::from)
                .unwrap_or_default()
        }
        _ => String::new(),
    }
}

/// ACPI battery values are DWORDs; AML Ones is the same unknown marker.
fn package_integer(pkg: &[Value], index: usize) -> Result<u64, BatteryError> {
    match pkg[index] {
        Value::Integer(u64::MAX) => Ok(0xffff_ffff),
        Value::Integer(value) if value <= u32::MAX as u64 => Ok(value),
        _ => Err(BatteryError::InvalidField),
    }
}

/// Decode a `_BIX` return Value. Public so tests can exercise the
/// decode against a synthetic package without touching the live
/// AML namespace.
pub fn decode_bix(v: &Value) -> Result<BatteryInfo, BatteryError> {
    let pkg = match v {
        Value::Package(p) => p,
        _ => return Err(BatteryError::NotAPackage),
    };
    // _BIX revision 0 has 20 fields (indices 0..=19). Some firmware
    // ships extra trailing fields; ignore them.
    if pkg.len() < 20 {
        return Err(BatteryError::PackageTooShort);
    }
    if package_integer(pkg, 1)? > 1 {
        return Err(BatteryError::InvalidField);
    }
    Ok(BatteryInfo {
        revision: package_integer(pkg, 0)?,
        power_unit: package_integer(pkg, 1)?,
        design_capacity: package_integer(pkg, 2)?,
        last_full_charge: package_integer(pkg, 3)?,
        technology: package_integer(pkg, 4)?,
        design_voltage: package_integer(pkg, 5)?,
        design_capacity_warning: package_integer(pkg, 6)?,
        design_capacity_low: package_integer(pkg, 7)?,
        cycle_count: package_integer(pkg, 8)?,
        measurement_accuracy: package_integer(pkg, 9)?,
        max_sampling_time_ms: package_integer(pkg, 10)?,
        min_sampling_time_ms: package_integer(pkg, 11)?,
        max_averaging_interval_ms: package_integer(pkg, 12)?,
        min_averaging_interval_ms: package_integer(pkg, 13)?,
        capacity_granularity_1: package_integer(pkg, 14)?,
        capacity_granularity_2: package_integer(pkg, 15)?,
        model_number: package_string(pkg, 16),
        serial_number: package_string(pkg, 17),
        battery_type: package_string(pkg, 18),
        oem_info: package_string(pkg, 19),
    })
}

/// Decode a `_BIX` package that lacks field 0 (the revision): its 19
/// elements are `_BIX` fields 1..=19, and the revision reads 0. Linux
/// decodes the NEC LZ750/LS's `_BIX` this way under the
/// `battery_bix_broken_package` DMI quirk (`extract_package` from
/// `extended_info_offsets + 1`, drivers/acpi/battery.c); see
/// [`crate::battery_quirks`].
pub fn decode_bix_without_revision(v: &Value) -> Result<BatteryInfo, BatteryError> {
    let pkg = match v {
        Value::Package(p) => p,
        _ => return Err(BatteryError::NotAPackage),
    };
    if pkg.len() < 19 {
        return Err(BatteryError::PackageTooShort);
    }
    let mut shifted = narf_aml::shared_vec();
    shifted.push(Value::Integer(0));
    shifted.extend(pkg.iter().cloned());
    decode_bix(&Value::Package(shifted))
}

/// Decode a `_BIF` return Value into the `_BIX` shape. Public so
/// tests can exercise the fallback decode against a synthetic
/// package without touching the live AML namespace.
///
/// `_BIF` layout (ACPI 6.5 §10.2.2.1, 13 fields): 0 power_unit,
/// 1 design_capacity, 2 last_full_charge, 3 technology,
/// 4 design_voltage, 5 design_capacity_warning,
/// 6 design_capacity_low, 7 capacity_granularity_1,
/// 8 capacity_granularity_2, 9 model_number, 10 serial_number,
/// 11 battery_type, 12 oem_info.
///
/// Fields `_BIF` does not carry are marked unknown exactly as
/// Linux does in `acpi_battery_get_info()`: `revision` 0,
/// `cycle_count` / measurement accuracy / sampling and averaging
/// times `0xFFFF_FFFF` (`ACPI_BATTERY_VALUE_UNKNOWN`). Numeric fields
/// must be DWORD integers; the supported units are 0 (energy) and 1 (charge).
///
/// Twin decoder: `narf_acpi::battery::decode_bif` decodes the
/// same method into the `narf_acpi` shape (dropping the
/// granularities); this one decodes into the `power` shape so the
/// shared info path needs no cross-crate conversion.
pub fn decode_bif(v: &Value) -> Result<BatteryInfo, BatteryError> {
    let pkg = match v {
        Value::Package(p) => p,
        _ => return Err(BatteryError::NotAPackage),
    };
    if pkg.len() < 13 {
        return Err(BatteryError::PackageTooShort);
    }
    if package_integer(pkg, 0)? > 1 {
        return Err(BatteryError::InvalidField);
    }
    // 0xFFFF_FFFF = "unknown" for the _BIX-only numeric fields.
    const UNKNOWN: u64 = 0xFFFF_FFFF;
    Ok(BatteryInfo {
        revision: 0,
        power_unit: package_integer(pkg, 0)?,
        design_capacity: package_integer(pkg, 1)?,
        last_full_charge: package_integer(pkg, 2)?,
        technology: package_integer(pkg, 3)?,
        design_voltage: package_integer(pkg, 4)?,
        design_capacity_warning: package_integer(pkg, 5)?,
        design_capacity_low: package_integer(pkg, 6)?,
        cycle_count: UNKNOWN,
        measurement_accuracy: UNKNOWN,
        max_sampling_time_ms: UNKNOWN,
        min_sampling_time_ms: UNKNOWN,
        max_averaging_interval_ms: UNKNOWN,
        min_averaging_interval_ms: UNKNOWN,
        capacity_granularity_1: package_integer(pkg, 7)?,
        capacity_granularity_2: package_integer(pkg, 8)?,
        model_number: package_string(pkg, 9),
        serial_number: package_string(pkg, 10),
        battery_type: package_string(pkg, 11),
        oem_info: package_string(pkg, 12),
    })
}

/// Decode a `_BST` return Value. Public so the trip-point and
/// state-bit tests can drive it from a synthetic Package.
///
/// The present rate tolerates the buggy-firmware negative 16-bit
/// rates Linux also fixes up (`drivers/acpi/battery.c:704-712`,
/// pinned v7.4-rc5 `fe6ff8d5`): some DSDTs report a negative s16
/// rate, or 0 as 65536, and Linux takes `abs((s16)rate_now)` when
/// `power_unit == MA`. This decode has no `power_unit` in scope,
/// so the fix-up applies to both units — a negative rate is never
/// a legitimate magnitude in either unit, and the sysfs bridge
/// already reports rates as unsigned magnitudes. The
/// `0xFFFF_FFFF` unknown sentinel is untouched: it arrives as a
/// positive 32-bit value, never as a 64-bit negative.
pub fn decode_bst(v: &Value) -> Result<BatteryStatus, BatteryError> {
    let pkg = match v {
        Value::Package(p) => p,
        _ => return Err(BatteryError::NotAPackage),
    };
    if pkg.len() < 4 {
        return Err(BatteryError::PackageTooShort);
    }
    let raw_state = package_integer(pkg, 0)?;
    if raw_state == 0xffff_ffff {
        return Err(BatteryError::InvalidField);
    }
    // Preserve the charge-limiting bit Linux also reports as Not charging.
    let state = BatteryStateBits::from_bits_truncate(raw_state);
    Ok(BatteryStatus {
        state,
        present_rate: decode_present_rate(&pkg[1])?,
        remaining_capacity: package_integer(pkg, 2)?,
        present_voltage: package_integer(pkg, 3)?,
    })
}

/// Decode `_BST[1]` (present rate) with Linux's negative-rate
/// fix-up (see [`decode_bst`]). A plain DWORD reads through;
/// a 64-bit two's-complement negative whose low 16 bits form a
/// negative s16 reads as its magnitude; anything else above
/// `u32::MAX` is garbage, not a rate.
fn decode_present_rate(v: &Value) -> Result<u64, BatteryError> {
    let raw = match v {
        Value::Integer(value) => *value,
        _ => return Err(BatteryError::InvalidField),
    };
    if raw <= u32::MAX as u64 {
        return Ok(raw);
    }
    let signed = raw as u16 as i16;
    if signed < 0 {
        Ok(signed.unsigned_abs() as u64)
    } else {
        Err(BatteryError::InvalidField)
    }
}

// ── Tests ───────────────────────────────────────────────────────────

mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_battery_decoder_rejects_noninteger_telemetry() -> TestResult {
        let mut status = vec![
            Value::Integer(0),
            Value::Integer(100),
            Value::Integer(50),
            Value::Integer(12000),
        ];
        status[2] = Value::String(narf_aml::SharedString::from("50"));
        if decode_bst(&Value::Package(narf_aml::shared_vec_of(status)))
            != Err(BatteryError::InvalidField)
        {
            return TestResult::Fail("string battery telemetry silently became zero");
        }
        let mut info = vec![Value::Integer(0); 20];
        info[1] = Value::Integer(2);
        if decode_bix(&Value::Package(narf_aml::shared_vec_of(info)))
            != Err(BatteryError::InvalidField)
        {
            return TestResult::Fail("unknown battery unit was admitted as energy");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/battery",
        smoke_battery_decoder_rejects_noninteger_telemetry
    );

    fn smoke_battery_bix_decode() -> TestResult {
        // Synthetic _BIX package representing a typical Li-ion laptop
        // battery: 50 Wh design, 47 Wh last-full, 12 V nominal,
        // 312 cycles, "BAT0/Li-ion/ACME".
        let pkg = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0),                                       // revision
            Value::Integer(0),                                       // power_unit = mW/mWh
            Value::Integer(50_000),                                  // design_capacity (mWh)
            Value::Integer(47_000),                                  // last_full_charge
            Value::Integer(1),                                       // technology = secondary
            Value::Integer(12_000),                                  // design_voltage (mV)
            Value::Integer(5_000),                                   // warning
            Value::Integer(2_500),                                   // low
            Value::Integer(312),                                     // cycle_count
            Value::Integer(80_000),                                  // measurement_accuracy
            Value::Integer(60_000),                                  // max_sampling_time_ms
            Value::Integer(1_000),                                   // min_sampling_time_ms
            Value::Integer(60_000),                                  // max_averaging_interval_ms
            Value::Integer(1_000),                                   // min_averaging_interval_ms
            Value::Integer(100),                                     // capacity_granularity_1
            Value::Integer(100),                                     // capacity_granularity_2
            Value::String(narf_aml::SharedString::from("Model-X")),  // model_number
            Value::String(narf_aml::SharedString::from("SN-12345")), // serial_number
            Value::String(narf_aml::SharedString::from("LIon")),     // battery_type
            Value::String(narf_aml::SharedString::from("ACME-OEM")), // oem_info
        ]));
        let bix = match decode_bix(&pkg) {
            Ok(b) => b,
            Err(_) => {
                return TestResult::Fail("decode_bix rejected a well-formed 20-field package")
            }
        };
        if bix.design_capacity != 50_000 {
            return TestResult::Fail("design_capacity mis-decoded");
        }
        if bix.last_full_charge != 47_000 {
            return TestResult::Fail("last_full_charge mis-decoded");
        }
        if bix.cycle_count != 312 {
            return TestResult::Fail("cycle_count mis-decoded");
        }
        if bix.design_voltage != 12_000 {
            return TestResult::Fail("design_voltage mis-decoded");
        }
        if bix.technology != 1 {
            return TestResult::Fail("technology mis-decoded");
        }
        if bix.battery_type != "LIon" {
            return TestResult::Fail("battery_type string mis-decoded");
        }
        if bix.model_number != "Model-X" {
            return TestResult::Fail("model_number string mis-decoded");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/battery", smoke_battery_bix_decode);

    fn smoke_battery_bst_state_bits() -> TestResult {
        // Case 1: discharging at 1 A, half full, 11.2 V.
        let pkg = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0b001), // discharging
            Value::Integer(1_000), // present_rate
            Value::Integer(23_500),
            Value::Integer(11_200),
        ]));
        let bst = match decode_bst(&pkg) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("decode_bst rejected a well-formed 4-tuple"),
        };
        if !bst.state.contains(BatteryStateBits::DISCHARGING) {
            return TestResult::Fail("DISCHARGING bit not set");
        }
        if bst.state.contains(BatteryStateBits::CHARGING) {
            return TestResult::Fail("CHARGING bit set on discharge package");
        }
        if bst.state.contains(BatteryStateBits::CRITICAL) {
            return TestResult::Fail("CRITICAL bit set spuriously");
        }
        if bst.present_rate != 1_000
            || bst.remaining_capacity != 23_500
            || bst.present_voltage != 11_200
        {
            return TestResult::Fail("present_rate/remaining/voltage mis-decoded");
        }

        // Case 2: charging + critical (firmware glitch — both can fire
        // during a low-battery start-charge sequence). Bit-truncate
        // mask covers the noise.
        let pkg2 = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0b110 | (0xff << 8)), // charging + critical + garbage
            Value::Integer(0xFFFF_FFFF),         // unknown rate
            Value::Integer(500),
            Value::Integer(11_500),
        ]));
        let bst2 = decode_bst(&pkg2).unwrap();
        if !bst2.state.contains(BatteryStateBits::CHARGING) {
            return TestResult::Fail("CHARGING bit not parsed from charging-critical pkg");
        }
        if !bst2.state.contains(BatteryStateBits::CRITICAL) {
            return TestResult::Fail("CRITICAL bit not parsed from charging-critical pkg");
        }
        if bst2.state.contains(BatteryStateBits::DISCHARGING) {
            return TestResult::Fail("DISCHARGING bit leaked from upper bits");
        }
        if bst2.present_rate != 0xFFFF_FFFF {
            return TestResult::Fail("0xFFFFFFFF unknown-rate sentinel mis-handled");
        }

        TestResult::Pass
    }
    kernel_test_in!("power/battery", smoke_battery_bst_state_bits);

    fn smoke_battery_bst_negative_rate_fixed_up() -> TestResult {
        // Linux drivers/acpi/battery.c:704-712 takes abs((s16)rate)
        // for buggy firmware reporting negative 16-bit rates. A
        // 64-bit two's-complement -1000 mA must decode as 1000,
        // not fail the whole _BST read (Refs #2735).
        let neg = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0b001),                 // discharging
            Value::Integer(0xffff_ffff_ffff_fc18), // -1000 as AML Integer
            Value::Integer(23_500),
            Value::Integer(11_200),
        ]));
        let bst = match decode_bst(&neg) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("negative s16 rate rejected the _BST package"),
        };
        if bst.present_rate != 1_000 {
            return TestResult::Fail("negative s16 rate did not decode as its magnitude");
        }
        // -1 decodes as 1.
        let neg_one = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0b001),
            Value::Integer(u64::MAX),
            Value::Integer(23_500),
            Value::Integer(11_200),
        ]));
        if decode_bst(&neg_one).map(|b| b.present_rate) != Ok(1) {
            return TestResult::Fail("-1 rate did not decode as 1");
        }
        // The 0xFFFFFFFF unknown sentinel is untouched — it is a
        // positive 32-bit value, not a 64-bit negative.
        let unknown = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0b001),
            Value::Integer(0xFFFF_FFFF),
            Value::Integer(23_500),
            Value::Integer(11_200),
        ]));
        if decode_bst(&unknown).map(|b| b.present_rate) != Ok(0xFFFF_FFFF) {
            return TestResult::Fail("unknown-rate sentinel changed by the fix-up");
        }
        // A large positive value above u32::MAX with a
        // non-negative low 16 bits is garbage, not a rate.
        let garbage = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0b001),
            Value::Integer(0x1_0000_0001),
            Value::Integer(23_500),
            Value::Integer(11_200),
        ]));
        if decode_bst(&garbage) != Err(BatteryError::InvalidField) {
            return TestResult::Fail("out-of-range rate above u32::MAX was admitted");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/battery", smoke_battery_bst_negative_rate_fixed_up);

    fn smoke_battery_bif_decode_maps_to_bix_shape() -> TestResult {
        // Synthetic _BIF package for the same Li-ion battery as
        // the _BIX smoke test above: 50 Wh design, 47 Wh
        // last-full, 12 V nominal, "Model-X / SN-12345 / LIon /
        // ACME-OEM". _BIF has no revision / cycle count /
        // measurement accuracy / sampling or averaging times, so
        // those must read as Linux's unknown markers.
        let pkg = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0),                                       // power_unit = mW/mWh
            Value::Integer(50_000),                                  // design_capacity (mWh)
            Value::Integer(47_000),                                  // last_full_charge
            Value::Integer(1),                                       // technology = secondary
            Value::Integer(12_000),                                  // design_voltage (mV)
            Value::Integer(5_000),                                   // warning
            Value::Integer(2_500),                                   // low
            Value::Integer(100),                                     // capacity_granularity_1
            Value::Integer(100),                                     // capacity_granularity_2
            Value::String(narf_aml::SharedString::from("Model-X")),  // model_number
            Value::String(narf_aml::SharedString::from("SN-12345")), // serial_number
            Value::String(narf_aml::SharedString::from("LIon")),     // battery_type
            Value::String(narf_aml::SharedString::from("ACME-OEM")), // oem_info
        ]));
        let bif = match decode_bif(&pkg) {
            Ok(b) => b,
            Err(_) => {
                return TestResult::Fail("decode_bif rejected a well-formed 13-field package")
            }
        };
        if bif.revision != 0 {
            return TestResult::Fail("_BIF-sourced revision must be 0 (no revision field)");
        }
        if bif.design_capacity != 50_000 || bif.last_full_charge != 47_000 {
            return TestResult::Fail("_BIF capacities mis-decoded");
        }
        if bif.design_voltage != 12_000 || bif.technology != 1 {
            return TestResult::Fail("_BIF voltage/technology mis-decoded");
        }
        if bif.capacity_granularity_1 != 100 || bif.capacity_granularity_2 != 100 {
            return TestResult::Fail("_BIF granularities mis-decoded");
        }
        // _BIX-only fields are unknown, not zero (a zero cycle
        // count would claim a brand-new battery).
        if bif.cycle_count != 0xFFFF_FFFF
            || bif.measurement_accuracy != 0xFFFF_FFFF
            || bif.max_sampling_time_ms != 0xFFFF_FFFF
            || bif.min_sampling_time_ms != 0xFFFF_FFFF
            || bif.max_averaging_interval_ms != 0xFFFF_FFFF
            || bif.min_averaging_interval_ms != 0xFFFF_FFFF
        {
            return TestResult::Fail("_BIX-only fields must read unknown (0xFFFFFFFF) from _BIF");
        }
        if bif.model_number != "Model-X"
            || bif.serial_number != "SN-12345"
            || bif.battery_type != "LIon"
            || bif.oem_info != "ACME-OEM"
        {
            return TestResult::Fail("_BIF string fields mis-decoded");
        }
        // Buffer-form strings (some firmware) must decode too.
        let mut buf_pkg = match pkg {
            Value::Package(p) => p,
            _ => return TestResult::Fail("unreachable"),
        };
        buf_pkg[9] = Value::Buffer(narf_aml::shared_vec_of([
            b'M', b'o', b'd', b'e', b'l', b'-', b'X', 0,
        ]));
        let bif2 = match decode_bif(&Value::Package(buf_pkg)) {
            Ok(b) => b,
            Err(_) => return TestResult::Fail("decode_bif rejected a Buffer-form model string"),
        };
        if bif2.model_number != "Model-X" {
            return TestResult::Fail("Buffer-form _BIF model string mis-decoded");
        }
        // A _BIF-sourced info still yields a real capacity ratio
        // — this is what _BIF-only firmware reports through sysfs
        // and the snapshot instead of 0/empty/Unknown.
        let bst = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0b001),
            Value::Integer(1_000),
            Value::Integer(23_500),
            Value::Integer(11_200),
        ]));
        let st = match decode_bst(&bst) {
            Ok(s) => s,
            Err(_) => return TestResult::Fail("decode_bst rejected a well-formed 4-tuple"),
        };
        let pct = (st.remaining_capacity * 100) / bif.last_full_charge;
        if pct != 50 {
            return TestResult::Fail("_BIF-only capacity ratio must be 50% (23500/47000)");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/battery", smoke_battery_bif_decode_maps_to_bix_shape);

    fn smoke_battery_bif_decode_rejects_short_pkg() -> TestResult {
        let pkg = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0),
            Value::Integer(0),
        ]));
        match decode_bif(&pkg) {
            Err(BatteryError::PackageTooShort) => {}
            _ => return TestResult::Fail("decode_bif accepted a 2-field package"),
        }
        match decode_bif(&Value::Integer(0)) {
            Err(BatteryError::NotAPackage) => {}
            _ => return TestResult::Fail("decode_bif accepted a non-Package value"),
        }
        TestResult::Pass
    }
    kernel_test_in!("power/battery", smoke_battery_bif_decode_rejects_short_pkg);

    fn smoke_battery_info_fallback_selection() -> TestResult {
        // Drives the pure fallback selector over all three
        // firmware shapes (_BIX-present, _BIF-only, neither)
        // plus the present-but-broken _BIX case, without a live
        // AML namespace. Mirrors the Linux order in
        // drivers/acpi/battery.c:582-672.
        use core::cell::Cell;

        fn bix_info() -> BatteryInfo {
            BatteryInfo {
                revision: 0,
                power_unit: 0,
                design_capacity: 50_000,
                last_full_charge: 47_000,
                technology: 1,
                design_voltage: 12_000,
                design_capacity_warning: 5_000,
                design_capacity_low: 2_500,
                cycle_count: 312,
                measurement_accuracy: 80_000,
                max_sampling_time_ms: 60_000,
                min_sampling_time_ms: 1_000,
                max_averaging_interval_ms: 60_000,
                min_averaging_interval_ms: 1_000,
                capacity_granularity_1: 100,
                capacity_granularity_2: 100,
                model_number: "Model-X".to_string(),
                serial_number: "SN-12345".to_string(),
                battery_type: "LIon".to_string(),
                oem_info: "ACME-OEM".to_string(),
            }
        }
        fn bif_info() -> BatteryInfo {
            let mut info = bix_info();
            info.cycle_count = 0xFFFF_FFFF;
            info.measurement_accuracy = 0xFFFF_FFFF;
            info
        }

        // Shape 1: _BIX present — it wins, and _BIF is never
        // evaluated (Linux only evaluates _BIF when _BIX fails).
        let bif_called = Cell::new(false);
        let (info, src) = match resolve_info(Ok(bix_info()), || {
            bif_called.set(true);
            Ok(bif_info())
        }) {
            Ok(pair) => pair,
            Err(_) => return TestResult::Fail("_BIX-present shape must succeed"),
        };
        if src != BatteryInfoSource::Bix || info.cycle_count != 312 {
            return TestResult::Fail("_BIX-present shape must report the _BIX info");
        }
        if bif_called.get() {
            return TestResult::Fail("_BIF must not be evaluated when _BIX succeeds");
        }

        // Shape 2: _BIF-only firmware — _BIX missing, _BIF
        // supplies the info.
        let (info, src) = match resolve_info(Err(BatteryError::MethodMissing), || Ok(bif_info())) {
            Ok(pair) => pair,
            Err(_) => return TestResult::Fail("_BIF-only shape must succeed via fallback"),
        };
        if src != BatteryInfoSource::Bif || info.last_full_charge != 47_000 {
            return TestResult::Fail("_BIF-only shape must report the _BIF info");
        }
        if info.cycle_count != 0xFFFF_FFFF {
            return TestResult::Fail("_BIF-sourced info must mark cycle_count unknown");
        }

        // Shape 2b: _BIX present but malformed — the fallback
        // still triggers (missing-method is not the only trigger).
        let (info, src) = match resolve_info(Err(BatteryError::PackageTooShort), || Ok(bif_info()))
        {
            Ok(pair) => pair,
            Err(_) => {
                return TestResult::Fail("present-but-broken _BIX must still fall back to _BIF")
            }
        };
        if src != BatteryInfoSource::Bif || info.design_capacity != 50_000 {
            return TestResult::Fail("broken-_BIX shape must report the _BIF info");
        }
        let (_, src) = match resolve_info(Err(BatteryError::EvalFailed), || Ok(bif_info())) {
            Ok(pair) => pair,
            Err(_) => return TestResult::Fail("eval-broken _BIX must still fall back to _BIF"),
        };
        if src != BatteryInfoSource::Bif {
            return TestResult::Fail("eval-broken _BIX must report the _BIF source");
        }

        // Shape 3: neither method — error, never fabricated info.
        match resolve_info(Err(BatteryError::MethodMissing), || {
            Err(BatteryError::MethodMissing)
        }) {
            Err(BatteryError::MethodMissing) => {}
            _ => return TestResult::Fail("neither-method shape must fail with MethodMissing"),
        }

        // Error precedence: a broken _BIX wins over a missing
        // _BIF (the firmware HAS a _BIX and it is unusable);
        // a missing _BIX defers to the _BIF error instead.
        match resolve_info(Err(BatteryError::PackageTooShort), || {
            Err(BatteryError::MethodMissing)
        }) {
            Err(BatteryError::PackageTooShort) => {}
            _ => {
                return TestResult::Fail(
                    "broken _BIX + missing _BIF must report the _BIX decode error",
                )
            }
        }
        match resolve_info(Err(BatteryError::MethodMissing), || {
            Err(BatteryError::NotAPackage)
        }) {
            Err(BatteryError::NotAPackage) => {}
            _ => {
                return TestResult::Fail(
                    "missing _BIX + broken _BIF must report the _BIF decode error",
                )
            }
        }
        match resolve_info(Err(BatteryError::EvalFailed), || {
            Err(BatteryError::MethodMissing)
        }) {
            Err(BatteryError::EvalFailed) => {}
            _ => {
                return TestResult::Fail(
                    "eval-broken _BIX + missing _BIF must report EvalFailed, not MethodMissing",
                )
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("power/battery", smoke_battery_info_fallback_selection);

    /// #2745: every AML failure used to read as `MethodMissing` (or
    /// `None`), so an EC timeout looked like a missing method. The
    /// taxonomy keeps missing, timed out, broken and absent apart, and
    /// only a timeout is transient.
    fn smoke_battery_error_taxonomy_keeps_timeout_distinct() -> TestResult {
        if BatteryError::from_aml(AmlError::MethodNotFound) != BatteryError::MethodMissing
            || BatteryError::from_aml(AmlError::Timeout) != BatteryError::Timeout
            || BatteryError::from_aml(AmlError::InterpreterTimeout) != BatteryError::Timeout
            || BatteryError::from_aml(AmlError::ExecutionLimit) != BatteryError::EvalFailed
            || BatteryError::from_aml(AmlError::FieldAccess) != BatteryError::EvalFailed
            || BatteryError::from_aml(AmlError::NoReturnValue) != BatteryError::EvalFailed
        {
            return TestResult::Fail("battery AML error collapsed into the wrong class");
        }
        for error in [
            BatteryError::NotAPackage,
            BatteryError::PackageTooShort,
            BatteryError::MethodMissing,
            BatteryError::EvalFailed,
            BatteryError::InvalidField,
            BatteryError::NotPresent,
        ] {
            if error.is_transient() {
                return TestResult::Fail("a permanent battery error read as transient");
            }
        }
        if !BatteryError::Timeout.is_transient() {
            return TestResult::Fail("an EC timeout must be transient");
        }
        let bif = || {
            decode_bif(&Value::Package(narf_aml::shared_vec_of([
                Value::Integer(1),
                Value::Integer(4_000),
                Value::Integer(3_800),
                Value::Integer(1),
                Value::Integer(11_100),
                Value::Integer(400),
                Value::Integer(200),
                Value::Integer(10),
                Value::Integer(10),
                Value::String(narf_aml::SharedString::from("M")),
                Value::String(narf_aml::SharedString::from("S")),
                Value::String(narf_aml::SharedString::from("LION")),
                Value::String(narf_aml::SharedString::from("OEM")),
            ])))
        };
        // A timed-out _BIX still falls back to _BIF, as Linux does.
        match resolve_info(Err(BatteryError::Timeout), bif) {
            Ok((_, BatteryInfoSource::Bif)) => {}
            _ => return TestResult::Fail("timed-out _BIX did not fall back to _BIF"),
        }
        // A timeout is never masked: not by a missing _BIF, not by a
        // broken _BIX.
        if resolve_info(Err(BatteryError::Timeout), || {
            Err(BatteryError::MethodMissing)
        })
        .err()
            != Some(BatteryError::Timeout)
            || resolve_info(Err(BatteryError::EvalFailed), || Err(BatteryError::Timeout)).err()
                != Some(BatteryError::Timeout)
            || resolve_info(Err(BatteryError::MethodMissing), || {
                Err(BatteryError::Timeout)
            })
            .err()
                != Some(BatteryError::Timeout)
        {
            return TestResult::Fail("an info-path EC timeout was reported as a permanent error");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/battery",
        smoke_battery_error_taxonomy_keeps_timeout_distinct
    );

    fn smoke_battery_decode_rejects_short_pkg() -> TestResult {
        let pkg = Value::Package(narf_aml::shared_vec_of([
            Value::Integer(0),
            Value::Integer(0),
        ]));
        match decode_bix(&pkg) {
            Err(BatteryError::PackageTooShort) => {}
            _ => return TestResult::Fail("decode_bix accepted a 2-field package"),
        }
        let pkg = Value::Package(narf_aml::shared_vec_of([Value::Integer(0)]));
        match decode_bst(&pkg) {
            Err(BatteryError::PackageTooShort) => {}
            _ => return TestResult::Fail("decode_bst accepted a 1-field package"),
        }
        // Not a package at all
        match decode_bix(&Value::Integer(0)) {
            Err(BatteryError::NotAPackage) => {}
            _ => return TestResult::Fail("decode_bix accepted a non-Package value"),
        }
        TestResult::Pass
    }
    kernel_test_in!("power/battery", smoke_battery_decode_rejects_short_pkg);

    fn smoke_battery_btp_trip_notify_fanout() -> TestResult {
        use super::{
            __reset_for_test, notify, notify_capacity_low, subscribe, subscriber_count,
            BatteryTripEvent,
        };
        use alloc::sync::Arc;
        use narf_lib::sync::IrqSafeSpinLock;

        __reset_for_test();
        if subscriber_count() != 0 {
            return TestResult::Fail("fresh subscriber list must be empty");
        }

        // Use a spinlock-protected Vec to collect events from the callback.
        let events: Arc<IrqSafeSpinLock<Vec<BatteryTripEvent>>> =
            Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let ev_clone = Arc::clone(&events);
        subscribe(move |e| {
            ev_clone.lock().push(*e);
        });

        if subscriber_count() != 1 {
            return TestResult::Fail("subscriber_count must be 1 after subscribe");
        }

        // Notify(0x80) → StatusChanged.
        notify(0x80);
        {
            let evs = events.lock();
            if evs.len() != 1 || evs[0] != BatteryTripEvent::StatusChanged {
                return TestResult::Fail("notify(0x80) must yield StatusChanged");
            }
        }

        // Notify(0x81) → InfoChanged.
        notify(0x81);
        {
            let evs = events.lock();
            if evs.len() != 2 || evs[1] != BatteryTripEvent::InfoChanged {
                return TestResult::Fail("notify(0x81) must yield InfoChanged");
            }
        }

        // notify_capacity_low() → CapacityLow.
        notify_capacity_low();
        {
            let evs = events.lock();
            if evs.len() != 3 || evs[2] != BatteryTripEvent::CapacityLow {
                return TestResult::Fail("notify_capacity_low must yield CapacityLow");
            }
        }

        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/battery", smoke_battery_btp_trip_notify_fanout);

    /// AML `Notify` codes map onto the battery fan-out the way Linux's
    /// `acpi_battery_notify_work` treats them: only 0x81 re-reads info (#2724).
    fn smoke_battery_aml_notify_codes_fan_out() -> TestResult {
        use super::{__reset_for_test, battery_notify, subscribe, BatteryTripEvent};
        use alloc::sync::Arc;
        use narf_lib::sync::IrqSafeSpinLock;

        __reset_for_test();
        let events: Arc<IrqSafeSpinLock<Vec<BatteryTripEvent>>> =
            Arc::new(IrqSafeSpinLock::new(Vec::new()));
        let sink = Arc::clone(&events);
        subscribe(move |e| sink.lock().push(*e));

        for (code, want) in [
            (0x80, BatteryTripEvent::StatusChanged),
            (0x81, BatteryTripEvent::InfoChanged),
            (0x00, BatteryTripEvent::StatusChanged),
            (0x01, BatteryTripEvent::StatusChanged),
            (0x82, BatteryTripEvent::StatusChanged),
        ] {
            let before = events.lock().len();
            battery_notify("\\_SB.BAT0", code);
            let evs = events.lock();
            if evs.len() != before + 1 || evs[before] != want {
                __reset_for_test();
                return TestResult::Fail("AML battery Notify code mapped to the wrong event");
            }
        }
        __reset_for_test();
        TestResult::Pass
    }
    kernel_test_in!("power/battery", smoke_battery_aml_notify_codes_fan_out);
}
