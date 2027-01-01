// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-platform-acpi-input`.
//!
//! Coverage (hardware-independent — QEMU has no ACPI lid/buttons):
//! - Definitions: HID table ↔ kinds, key/switch codes, cookie
//!   round-trip, classification rejects unknown HIDs.
//! - Shared state machine against a fake backend: lid prime +
//!   dedup + transition, unknown `_LID` reports nothing, button
//!   press+release pairing, non-0x80 notifies ignored.
//! - Quad codec pin: the shared-by-path codec still decodes the
//!   Integer result `_LID` returns.
//!
//! The module backend's KABI calls are exercised by the `.ko` build
//! (`cargo narf build build-module` compiles + `nm -u` gate) and by
//! the KABI-side smokes in `modules/src/kabi_input.rs`.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::defs::{classify_hid, Kind, HIDS, KEY_POWER, KEY_SLEEP, KINDS, SW_LID};
use crate::driver::{self, Backend};
use crate::quad;

/// Fake backend: `lid` is 0 unknown / 1 open / 2 closed; reports
/// are counted and the last of each kind recorded packed
/// (`code << 1 | value`, `u32::MAX` = none).
struct FakeBackend {
    lid: AtomicU32,
    keys: AtomicU32,
    last_key: AtomicU32,
    switches: AtomicU32,
    last_switch: AtomicU32,
    suspended: AtomicBool,
}

impl FakeBackend {
    const fn new(lid: u32) -> Self {
        Self {
            lid: AtomicU32::new(lid),
            keys: AtomicU32::new(0),
            last_key: AtomicU32::new(u32::MAX),
            switches: AtomicU32::new(0),
            last_switch: AtomicU32::new(u32::MAX),
            suspended: AtomicBool::new(false),
        }
    }
}

impl Backend for FakeBackend {
    fn report_key(&self, code: u16, pressed: bool) -> Result<(), ()> {
        self.keys.fetch_add(1, Ordering::Relaxed);
        self.last_key
            .store((u32::from(code) << 1) | pressed as u32, Ordering::Relaxed);
        Ok(())
    }

    fn report_switch(&self, code: u16, on: bool) -> Result<(), ()> {
        self.switches.fetch_add(1, Ordering::Relaxed);
        self.last_switch
            .store((u32::from(code) << 1) | on as u32, Ordering::Relaxed);
        Ok(())
    }

    fn read_lid_closed(&self, _lid_path: &str) -> Option<bool> {
        match self.lid.load(Ordering::Relaxed) {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        }
    }

    fn suspended(&self) -> bool {
        self.suspended.load(Ordering::Relaxed)
    }
}

fn smoke_acpi_input_defs() -> TestResult {
    // HID buffer is the kinds' HIDs, NUL-separated, in order.
    let mut expected = [0u8; 24];
    let mut pos = 0;
    for kind in KINDS {
        expected[pos..pos + 7].copy_from_slice(kind.hid().as_bytes());
        pos += 8;
    }
    if HIDS != &expected[..pos] {
        return TestResult::Fail("HID buffer must match the kind table");
    }
    for kind in KINDS {
        if classify_hid(kind.hid()) != Some(kind) {
            return TestResult::Fail("each HID must classify to its kind");
        }
        if Kind::from_cookie(kind as u64) != Some(kind) {
            return TestResult::Fail("cookie must round-trip to its kind");
        }
    }
    if classify_hid("PNP0C0D ").is_some() || classify_hid("pnp0c0d").is_some() {
        return TestResult::Fail("classification must be exact-match");
    }
    if Kind::from_cookie(3).is_some() {
        return TestResult::Fail("unknown cookie must not classify");
    }
    if Kind::PowerButton.key_code() != Some(KEY_POWER)
        || Kind::SleepButton.key_code() != Some(KEY_SLEEP)
        || Kind::Lid.key_code().is_some()
        || KEY_POWER != 116
        || KEY_SLEEP != 142
        || SW_LID != 0
    {
        return TestResult::Fail("evdev codes must match Linux KEY_POWER/KEY_SLEEP/SW_LID");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/acpi-input", smoke_acpi_input_defs);

fn smoke_acpi_input_lid_state_machine() -> TestResult {
    driver::__reset_for_test();
    // Unknown _LID: prime reports nothing.
    let backend = FakeBackend::new(0);
    if driver::refresh_lid(&backend, "\\_SB.LID") {
        return TestResult::Fail("unknown lid state must not report");
    }
    // Open: first known state reports SW_LID off; repeat dedups.
    backend.lid.store(1, Ordering::Relaxed);
    if !driver::refresh_lid(&backend, "\\_SB.LID") || driver::refresh_lid(&backend, "\\_SB.LID") {
        return TestResult::Fail("lid prime must report once, then dedup");
    }
    if backend.switches.load(Ordering::Relaxed) != 1
        || backend.last_switch.load(Ordering::Relaxed) != (u32::from(SW_LID) << 1)
    {
        return TestResult::Fail("lid open must report SW_LID off");
    }
    // Notify(0x80) after closing reports SW_LID on; other notify
    // values are ignored even when the state changed under them.
    backend.lid.store(2, Ordering::Relaxed);
    driver::on_notify(&backend, Kind::Lid, "\\_SB.LID", 0x00);
    if backend.switches.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("non-0x80 notify must be ignored");
    }
    driver::on_notify(&backend, Kind::Lid, "\\_SB.LID", 0x80);
    if backend.switches.load(Ordering::Relaxed) != 2
        || backend.last_switch.load(Ordering::Relaxed) != ((u32::from(SW_LID) << 1) | 1)
    {
        return TestResult::Fail("lid close notify must report SW_LID on");
    }
    driver::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/acpi-input",
    smoke_acpi_input_lid_state_machine
);

fn smoke_acpi_input_button_pairs() -> TestResult {
    let backend = FakeBackend::new(0);
    driver::on_notify(&backend, Kind::PowerButton, "\\_SB.PWRB", 0x80);
    if backend.keys.load(Ordering::Relaxed) != 2
        || backend.last_key.load(Ordering::Relaxed) != (u32::from(KEY_POWER) << 1)
    {
        return TestResult::Fail("power notify must report KEY_POWER press+release");
    }
    driver::on_notify(&backend, Kind::SleepButton, "\\_SB.SLPB", 0x80);
    if backend.keys.load(Ordering::Relaxed) != 4
        || backend.last_key.load(Ordering::Relaxed) != (u32::from(KEY_SLEEP) << 1)
    {
        return TestResult::Fail("sleep notify must report KEY_SLEEP press+release");
    }
    driver::on_notify(&backend, Kind::PowerButton, "\\_SB.PWRB", 0x81);
    if backend.keys.load(Ordering::Relaxed) != 4 {
        return TestResult::Fail("non-0x80 button notify must be ignored");
    }
    // The press that wakes the system up is not a key press.
    backend.suspended.store(true, Ordering::Relaxed);
    driver::on_notify(&backend, Kind::PowerButton, "\\_SB.PWRB", 0x80);
    if backend.keys.load(Ordering::Relaxed) != 4 {
        return TestResult::Fail("a suspended button must not report a key");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/acpi-input", smoke_acpi_input_button_pairs);

fn smoke_acpi_input_quad_lid_result() -> TestResult {
    // The _LID result shape: one Integer quad, value 0 (closed).
    let mut out = [0u8; quad::QUAD_LEN];
    out[0..4].copy_from_slice(&quad::TAG_INTEGER.to_le_bytes());
    if quad::decode_integer_result(&out) != Ok(0) {
        return TestResult::Fail("Integer 0 quad must decode (lid closed)");
    }
    out[8..16].copy_from_slice(&1u64.to_le_bytes());
    if quad::decode_integer_result(&out) != Ok(1) {
        return TestResult::Fail("Integer 1 quad must decode (lid open)");
    }
    if quad::decode_integer_result(&out[..16]).is_ok() {
        return TestResult::Fail("short quad stream must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/acpi-input",
    smoke_acpi_input_quad_lid_result
);

fn smoke_acpi_input_lid_switch_caps() -> TestResult {
    // The Lid Switch evdev node logind/libinput read SW_LID from
    // (#4139): name/phys identity, BUS_HOST, EV_SW SW_LID + EV_SYN,
    // and no key caps (it is a switch, not a button).
    let caps = crate::builtin::lid_switch_caps();
    if caps.name != "Lid Switch"
        || caps.phys != "PNP0C0D/button/input0"
        || caps.id.bustype != narf_input::evdev::bus::HOST
        || !caps.has(narf_input::evdev::EventType::Sw, SW_LID)
        || caps.has(narf_input::evdev::EventType::Key, KEY_POWER)
    {
        return TestResult::Fail("Lid Switch caps mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/acpi-input",
    smoke_acpi_input_lid_switch_caps
);
