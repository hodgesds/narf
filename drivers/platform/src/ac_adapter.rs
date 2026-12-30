// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/acpi/ac.c.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/acpi/ac.c

//! ACPI AC Adapter driver — clean-room.
//!
//! Spec: ACPI 6.5 §10.3 AC Adapters and Power Source Objects.
//!   <https://uefi.org/specs/ACPI/>
//!
//! Walks the AML namespace for `ACPI0003` (AC Adapter) devices
//! and registers one `AcAdapter` per device. `_PSR` returns
//! `Integer(0)` (off-line / running on battery) or non-zero
//! (on-line / mains attached, as Linux treats it); we re-evaluate the method per
//! `is_charging()` query so the answer reflects the live state
//! when the user yanks the cable.

use narf_lib::tcb_arena::TcbArc;

use narf_power::ac::{self, AcAdapter as FirmwareAdapter};
use narf_power::{register_source, PowerSource, PowerSourceType};

#[derive(Debug)]
pub struct AcAdapter {
    /// Fully-qualified namespace path of the adapter device, e.g.
    /// `"\\_SB.AC"`. `_PSR` is evaluated against `<path>._PSR`.
    firmware: FirmwareAdapter,
    name: &'static str,
}

impl AcAdapter {
    fn probe(firmware: FirmwareAdapter, name: &'static str) -> Result<Self, ac::AcError> {
        // Linux acpi_ac_probe reads the initial state before registering
        // the supply. Ok(false) is a valid offline adapter, not an error.
        firmware.present()?;
        Ok(Self { firmware, name })
    }
}

impl PowerSource for AcAdapter {
    fn source_type(&self) -> PowerSourceType {
        PowerSourceType::AcAdaptor
    }

    /// AC adapter has no capacity; the value is meaningful only
    /// for batteries. Reports 100 when on-line, 0 when off-line —
    /// matches the convention `power::list_sources` consumers
    /// already use for "is the wall power present?".
    fn capacity_percent(&self) -> u8 {
        if self.is_charging() {
            100
        } else {
            0
        }
    }

    /// True iff the adapter reports on-line (mains attached).
    /// Naming is "is_charging" because that's the trait shape;
    /// for an AC adapter "online" is the equivalent state and is
    /// what `power-monitor` should display as `(charging)` when
    /// reporting any battery.
    fn is_charging(&self) -> bool {
        self.firmware.present() == Ok(true)
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

/// Stage::Subsys init. No-op when no `ACPI0003` device is present
/// (desktop / virtual host without AC adapter telemetry). Registers only
/// the adapters that probed: one whose `_PSR` fails at probe is not
/// bound, as `acpi_ac_probe` fails with `-ENODEV`.
pub fn init() {
    const NAMES: &[&str] = &["AC0", "AC1", "AC2", "AC3"];
    for (i, dev) in ac::adapters().into_iter().enumerate() {
        let name: &'static str = NAMES.get(i).copied().unwrap_or("ACX");
        if let Ok(ac) = AcAdapter::probe(dev, name) {
            register_source(TcbArc::new(ac));
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_ac_probe_requires_integer_psr() -> TestResult {
        // SAFETY: serialized kernel-test namespace fixture; no firmware I/O.
        let _scope = unsafe { narf_aml::__test_namespace_scope() };
        // Method (_PSR, 0) { Return (Zero) } under a private device path.
        if narf_aml::__parse_body_for_test(b"\x14\x08_PSR\x00\xa4\x00", "\\XOFF").is_err()
            || narf_aml::__parse_body_for_test(b"\x14\x06_PSR\x00", "\\XVOI").is_err()
        {
            return TestResult::Fail("could not load _PSR probe fixtures");
        }
        let probe = |path: &str| AcAdapter::probe(FirmwareAdapter { path: path.into() }, "test");
        match probe("\\XOFF") {
            Ok(adapter) if !adapter.is_charging() => {}
            _ => return TestResult::Fail("valid offline adapter refused or reported online"),
        }
        if probe("\\XVOI").is_ok() || probe("\\XMIS").is_ok() {
            return TestResult::Fail("void or missing _PSR accepted as offline");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/platform/ac_adapter",
        smoke_ac_probe_requires_integer_psr
    );
}
