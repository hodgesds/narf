// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ACPI Control Method Battery driver — clean-room.
//!
//! Spec: ACPI 6.5 §10.2 Control Method Batteries.
//!   <https://uefi.org/specs/ACPI/>
//!
//! Walks the AML namespace for the battery IDs Linux binds
//! (`PNP0C0A`, the Control Method Battery, and the Surface Go 3's
//! `MSHW0146`; `narf_power::battery::BATTERY_HIDS`) and registers one
//! `AcpiBattery` per device whose first update succeeds, retried as
//! Linux `acpi_battery_update_retry` does. Live state
//! (charge level, charging flag) is sourced from the AML
//! `_BST` method on each call; the last-full-charge denominator
//! for `capacity_percent()` comes from the shared info path
//! (`narf_power::battery::BatteryDevice::info`: `_BIX` first,
//! `_BIF` fallback — Refs #2725), so a `_BIX`-only firmware
//! populates the denominator exactly like a `_BIF`-only one
//! instead of falling back to the fabricated 100/50.
//!
//! `_BST` returns `Package(4)` of integers (ACPI 6.5 §10.2.2.6):
//!     0  Battery State           bit0=discharging, bit1=charging,
//!                                 bit2=critical
//!     1  Present Rate            mA or mW
//!     2  Remaining Capacity      mAh or mWh
//!     3  Present Voltage         mV
//!
//! Static info comes from `_BIX` (`Package(20)`, ACPI 6.5
//! §10.2.2.2) with `_BIF` fallback (`Package(13)`, §10.2.2.1) —
//! see `narf_power::battery::decode_bix` / `decode_bif` for the
//! field layouts.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_aml::eval::evaluate_method;
use narf_aml::Value;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::battery::{BatteryDevice, BatteryError, BatteryTripEvent};
use narf_power::{register_source, PowerSource, PowerSourceType};

/// Attempts at a battery's first update before the probe gives up.
/// Linux `acpi_battery_update_retry` (drivers/acpi/battery.c): some
/// firmware fails `_BIF` / `_BIX` on the first calls while the EC is
/// not ready yet, so the probe tries 5 times and fails only when
/// every attempt failed.
const PROBE_ATTEMPTS: u32 = 5;

/// Wait between two probe attempts, in microseconds (Linux `msleep(20)`).
const PROBE_RETRY_DELAY_US: u64 = 20_000;

/// Per-battery state pulled at init time. The full-charge capacity
/// is the denominator for `capacity_percent`; we cache it in a
/// `IrqSafeSpinLock` rather than `AtomicU64` because a future
/// resample (post charge cycle) wants to refresh it without
/// reordering vs the path string.
#[derive(Debug)]
pub struct AcpiBattery {
    /// Fully-qualified namespace path of the battery device, e.g.
    /// `"\\_SB.PCI0.LPC0.EC0.BAT0"`. `_BST` / `_BIX` / `_BIF` are
    /// evaluated against `<path>._BST` / `<path>._BIX` /
    /// `<path>._BIF`.
    path: String,
    /// `LastFullChargeCapacity` from the shared info path
    /// (`_BIX` first, `_BIF` fallback); the units (mAh vs mWh)
    /// are determined by the info's PowerUnit but cancel in the
    /// percentage ratio so we don't need to keep them.
    /// `0` means "neither `_BIX` nor `_BIF` yielded info — fall
    /// back to design capacity-based heuristic" (which we don't
    /// have either, so we just report 100% if charging / 50%
    /// otherwise; that fabrication is #2728's scope).
    full_capacity: IrqSafeSpinLock<u64>,
    /// `DesignCapacity` from the same info path; the denominator
    /// fallback when `LastFullChargeCapacity` is unknown (Linux
    /// `acpi_battery_get_property`, drivers/acpi/battery.c).
    design_capacity: IrqSafeSpinLock<u64>,
    /// Set when the firmware said the battery info changed (notify
    /// 0x81, also sent by the resume re-read when the info differs):
    /// the next read evaluates `_BIX` / `_BIF` again. Linux re-reads
    /// the info on `ACPI_BATTERY_NOTIFY_INFO` and after resume
    /// (`acpi_battery_notify`, `battery_notify`). A flag, because
    /// the notify path must not evaluate AML.
    info_stale: AtomicBool,
    /// Static name leaked once per battery so the `&'static str`
    /// PowerSource API is honoured. `BAT0`, `BAT1`, ... per device
    /// index — readable enough for the boot log without needing
    /// per-instance namespace inspection.
    name: &'static str,
}

impl AcpiBattery {
    fn new(path: String, name: &'static str) -> Self {
        Self {
            path,
            full_capacity: IrqSafeSpinLock::new(0),
            design_capacity: IrqSafeSpinLock::new(0),
            info_stale: AtomicBool::new(false),
            name,
        }
    }

    fn device(&self) -> BatteryDevice {
        BatteryDevice {
            path: self.path.clone(),
        }
    }

    /// Evaluate `<path>._BST` and return the raw 4-tuple. `None` if
    /// the method is missing or returned the wrong shape, and when
    /// `_STA` does not report the battery installed: Linux reads a
    /// battery's state only while it is present
    /// (`acpi_battery_get_property`, drivers/acpi/battery.c), so a
    /// pulled battery reads as unknown, never as its last state.
    fn read_bst(&self) -> Option<[u64; 4]> {
        let bat = BatteryDevice {
            path: self.path.clone(),
        };
        if bat.present() != Ok(true) {
            return None;
        }
        let mut method = self.path.clone();
        method.push_str("._BST");
        let v = evaluate_method(&method, &[]).ok()?;
        let pkg = match v {
            Value::Package(p) => p,
            _ => return None,
        };
        if pkg.len() < 4 {
            return None;
        }
        Some([
            pkg[0].as_integer(),
            pkg[1].as_integer(),
            pkg[2].as_integer(),
            pkg[3].as_integer(),
        ])
    }

    /// Refresh `full_capacity` from the shared info path
    /// (`_BIX` first, `_BIF` fallback). Called at init; any
    /// caller can re-invoke after a known charge-cycle event.
    /// A `0` / `0xFFFF_FFFF` last-full-charge is "unknown" and
    /// leaves the cached value untouched rather than caching a
    /// denominator that would divide every later poll by zero.
    pub fn refresh_full_capacity(&self) {
        let _ = self.read_info();
    }

    /// [`Self::refresh_full_capacity`], reporting whether the info
    /// could be read. A failed read keeps the cached values, as Linux
    /// keeps the old info when an update fails.
    fn read_info(&self) -> Result<(), BatteryError> {
        let info = self.device().info()?;
        let full = info.last_full_charge;
        if full != 0 && full != 0xFFFF_FFFF {
            *self.full_capacity.lock() = full;
        }
        let design = info.design_capacity;
        if design != 0 && design != 0xFFFF_FFFF {
            *self.design_capacity.lock() = design;
        }
        Ok(())
    }

    /// One probe-time update, as Linux `acpi_battery_update(battery,
    /// false)` (drivers/acpi/battery.c): `_STA` first, and an empty
    /// slot is a successful update with nothing more to read; an
    /// installed battery needs its info (`_BIX`, `_BIF` fallback) and
    /// its state (`_BST`). Any failed read fails the update.
    fn probe_update(&self) -> Result<(), BatteryError> {
        let device = self.device();
        if !device.present()? {
            return Ok(());
        }
        self.read_info()?;
        device.status().map(|_| ())
    }

    /// Note that the firmware reported new battery info. Only sets a
    /// flag: this runs from the notify fan-out.
    fn mark_info_stale(&self) {
        self.info_stale.store(true, Ordering::Release);
    }

    /// Read the info again if the firmware said it changed since the
    /// last read. A failed read keeps the old info until the next
    /// info notify, as Linux does.
    fn refresh_if_stale(&self) {
        if self.info_stale.swap(false, Ordering::AcqRel) {
            self.refresh_full_capacity();
        }
    }
}

/// Run `update` until it succeeds, at most [`PROBE_ATTEMPTS`] times,
/// calling `wait` between two attempts: Linux
/// `acpi_battery_update_retry`. Returns the last error when every
/// attempt failed.
fn update_retry<E>(
    mut update: impl FnMut() -> Result<(), E>,
    mut wait: impl FnMut(),
) -> Result<(), E> {
    let mut attempt = 1;
    loop {
        match update() {
            Ok(()) => return Ok(()),
            Err(error) if attempt >= PROBE_ATTEMPTS => return Err(error),
            Err(_) => {
                wait();
                attempt += 1;
            }
        }
    }
}

impl PowerSource for AcpiBattery {
    fn source_type(&self) -> PowerSourceType {
        PowerSourceType::Battery
    }

    fn capacity_percent(&self) -> u8 {
        self.refresh_if_stale();
        let bst = match self.read_bst() {
            Some(b) => b,
            None => return 0,
        };
        let remaining = bst[2];
        if *self.full_capacity.lock() == 0 && *self.design_capacity.lock() == 0 {
            // No info yet: the battery may have been absent at init and
            // inserted since. Linux reads the info on (re-)insertion.
            self.refresh_full_capacity();
        }
        let mut full = *self.full_capacity.lock();
        if full == 0 {
            // Linux falls back to design capacity when the last-full
            // capacity is unknown.
            full = *self.design_capacity.lock();
        }
        if full == 0 || remaining == 0xFFFF_FFFF {
            // No usable denominator or an unknown remaining value: report
            // 0 ("unknown") instead of inventing 100%/50% (#2728). The
            // sysfs `capacity` attribute returns an error in this case.
            return 0;
        }
        // Round to nearest like Linux's DIV_ROUND_CLOSEST_ULL.
        let pct = remaining.saturating_mul(100).saturating_add(full / 2) / full;
        pct.min(100) as u8
    }

    fn is_charging(&self) -> bool {
        match self.read_bst() {
            Some(bst) => (bst[0] & 0x02) != 0, // bit 1 = charging
            None => false,
        }
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

/// Stage::Subsys init. Scans the AML namespace for PNP0C0A
/// (Control Method Battery) devices and registers a `PowerSource`
/// for each. No-op when no batteries are present (desktop /
/// virtual host without battery). A source whose battery `_STA`
/// reports absent reads as unknown until the battery is inserted.
pub fn init() {
    // The static-name set lets us keep `PowerSource::name -> &'static
    // str` while still exposing one slot per detected battery. Most
    // laptops have one battery; bumping past 4 is unheard-of so the
    // small fixed table is fine.
    const NAMES: &[&str] = &["BAT0", "BAT1", "BAT2", "BAT3"];
    let devices = narf_power::battery::enumerate();
    let mut bound: Vec<TcbArc<AcpiBattery>> = Vec::new();
    for (i, dev) in devices.into_iter().enumerate() {
        let name: &'static str = NAMES.get(i).copied().unwrap_or("BATX");
        let bat = TcbArc::new(AcpiBattery::new(dev.path, name));
        // Linux binds the battery only when its first update succeeds
        // (`acpi_battery_add`: `acpi_battery_update_retry`, then
        // `goto fail`). This runs in the synchronous initcall, so the
        // 20 ms wait is a busy wait (Linux `udelay`).
        let probe = update_retry(
            || bat.probe_update(),
            || crate::amd_smu::spin_us(PROBE_RETRY_DELAY_US),
        );
        if let Err(error) = probe {
            let _ = writeln!(
                narf_console::Writer,
                "  acpi-battery: {}: not bound, {PROBE_ATTEMPTS} updates failed ({error:?})",
                bat.path
            );
            continue;
        }
        register_source(bat.clone());
        bound.push(bat);
    }
    if bound.is_empty() {
        return;
    }
    // Info changes (notify 0x81, and the resume re-read's 0x81 when the
    // info differs) reach every bound battery: the fan-out does not say
    // which battery was notified, and a spare re-read is harmless.
    narf_power::battery::subscribe(move |event| {
        if *event == BatteryTripEvent::InfoChanged {
            for bat in &bound {
                bat.mark_info_stale();
            }
        }
    });
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// AML `<opcode> PkgLength <payload>`, with a two-byte PkgLength.
    fn package(opcode: &[u8], payload: &[u8]) -> Vec<u8> {
        let length = payload.len() + 2;
        assert!(length < 4096);
        let mut bytes = opcode.to_vec();
        bytes.extend_from_slice(&[0x40 | (length as u8 & 15), (length >> 4) as u8]);
        bytes.extend_from_slice(payload);
        bytes
    }

    /// `Device (<name>) { Name (_HID, "<hid>") <body> }`.
    fn device(name: &[u8; 4], hid: &str, body: &[u8]) -> Vec<u8> {
        let mut payload = name.to_vec();
        payload.extend_from_slice(b"\x08_HID\x0d");
        payload.extend_from_slice(hid.as_bytes());
        payload.push(0);
        payload.extend_from_slice(body);
        package(&[0x5b, 0x82], &payload)
    }

    /// `Method (_STA, 0) { Return (<value>) }`.
    fn sta(value: u8) -> Vec<u8> {
        package(&[0x14], &[b'_', b'S', b'T', b'A', 0x00, 0xa4, 0x0a, value])
    }

    fn smoke_battery_binds_both_linux_hids() -> TestResult {
        // SAFETY: serialized kernel-test namespace fixture; no firmware I/O.
        let _scope = unsafe { narf_aml::__test_namespace_scope() };
        let mut body = device(b"BATA", "PNP0C0A", &[]);
        body.extend_from_slice(&device(b"SGB3", "MSHW0146", &[]));
        body.extend_from_slice(&device(b"ACAD", "ACPI0003", &[]));
        if narf_aml::__parse_body_for_test(&body, "\\").is_err() {
            return TestResult::Fail("could not load the battery HID fixture");
        }
        let mut paths: Vec<String> = narf_power::battery::enumerate()
            .into_iter()
            .map(|battery| battery.path)
            .collect();
        paths.sort();
        if paths != ["\\BATA", "\\SGB3"] {
            return TestResult::Fail("PNP0C0A and MSHW0146 batteries not both enumerated");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/platform/battery",
        smoke_battery_binds_both_linux_hids
    );

    fn smoke_battery_probe_retries_first_update() -> TestResult {
        // The first update succeeds on the third attempt: two waits.
        let (mut calls, mut waits) = (0, 0);
        let result = update_retry(
            || {
                calls += 1;
                if calls < 3 {
                    Err(BatteryError::EvalFailed)
                } else {
                    Ok(())
                }
            },
            || waits += 1,
        );
        if result.is_err() || calls != 3 || waits != 2 {
            return TestResult::Fail("transient update failure was not retried");
        }

        // SAFETY: serialized kernel-test namespace fixture; no firmware I/O.
        let _scope = unsafe { narf_aml::__test_namespace_scope() };
        // BATI: installed (`_STA` bit 4) but no `_BIX` / `_BIF`.
        // BATE: an empty slot (`_STA` 0x0F).
        let mut body = device(b"BATI", "PNP0C0A", &sta(0x1f));
        body.extend_from_slice(&device(b"BATE", "PNP0C0A", &sta(0x0f)));
        if narf_aml::__parse_body_for_test(&body, "\\").is_err() {
            return TestResult::Fail("could not load the battery probe fixture");
        }
        let broken = AcpiBattery::new("\\BATI".into(), "BAT0");
        let (mut calls, mut waits) = (0, 0);
        let result = update_retry(
            || {
                calls += 1;
                broken.probe_update()
            },
            || waits += 1,
        );
        if result != Err(BatteryError::MethodMissing) || calls != 5 || waits != 4 {
            return TestResult::Fail("unreadable battery not tried 5 times, then refused");
        }
        let empty = AcpiBattery::new("\\BATE".into(), "BAT1");
        if empty.probe_update().is_err() {
            return TestResult::Fail("empty battery slot failed the probe");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/platform/battery",
        smoke_battery_probe_retries_first_update
    );
}
