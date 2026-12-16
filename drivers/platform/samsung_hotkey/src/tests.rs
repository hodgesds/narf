// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-platform-samsung-hotkey`.
//!
//! Coverage (hardware-independent — QEMU has no Samsung platform
//! device):
//! - Definitions: HID buffer ↔ HID list, every keymap entry pins
//!   its evdev code, unmapped values classify to nothing.
//! - Shared notify logic against a fake backend: a mapped hotkey
//!   reports a press+release pair, an unmapped value reports
//!   nothing.
//!
//! The module backend's KABI calls are exercised by the `.ko`
//! build (`cargo narf build build-module` compiles + `nm -u`
//! gate) and by the KABI-side smokes in `modules/src/kabi_input.rs`.

use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::defs::{
    key_code, HIDS, HIDS_LIST, KEYMAP, KEY_BRIGHTNESSDOWN, KEY_BRIGHTNESSUP, KEY_MUTE, KEY_SLEEP,
    KEY_TOUCHPAD_TOGGLE, KEY_VOLUMEDOWN, KEY_VOLUMEUP, KEY_WLAN,
};
use crate::driver::{self, Backend};

/// Fake backend: reports are counted and the last recorded packed
/// (`code << 1 | pressed`, `u32::MAX` = none).
struct FakeBackend {
    keys: AtomicU32,
    last_key: AtomicU32,
}

impl FakeBackend {
    const fn new() -> Self {
        Self {
            keys: AtomicU32::new(0),
            last_key: AtomicU32::new(u32::MAX),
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
}

fn smoke_samsung_hotkey_defs() -> TestResult {
    // HID buffer is the HID list, NUL-separated, in order.
    let mut expected = [0u8; 26];
    let mut pos = 0;
    for hid in HIDS_LIST {
        expected[pos..pos + hid.len()].copy_from_slice(hid.as_bytes());
        pos += hid.len() + 1;
    }
    if HIDS != &expected[..pos] {
        return TestResult::Fail("HID buffer must match the HID list");
    }
    // Every keymap entry resolves through key_code, and the evdev
    // codes are the Linux KEY_* values.
    for (value, code) in KEYMAP {
        if key_code(u64::from(value)) != Some(code) {
            return TestResult::Fail("every keymap entry must resolve");
        }
    }
    if key_code(0xA8) != Some(KEY_WLAN)
        || KEY_WLAN != 238
        || key_code(0xA9) != Some(KEY_TOUCHPAD_TOGGLE)
        || KEY_TOUCHPAD_TOGGLE != 530
        || key_code(0xAA) != Some(KEY_BRIGHTNESSUP)
        || KEY_BRIGHTNESSUP != 225
        || key_code(0xAB) != Some(KEY_BRIGHTNESSDOWN)
        || KEY_BRIGHTNESSDOWN != 224
        || key_code(0xAC) != Some(KEY_SLEEP)
        || KEY_SLEEP != 142
        || key_code(0xAD) != Some(KEY_MUTE)
        || KEY_MUTE != 113
        || key_code(0xAE) != Some(KEY_VOLUMEDOWN)
        || KEY_VOLUMEDOWN != 114
        || key_code(0xAF) != Some(KEY_VOLUMEUP)
        || KEY_VOLUMEUP != 115
    {
        return TestResult::Fail("evdev codes must match Linux KEY_* values");
    }
    // Unmapped values — including neighbours of the mapped range
    // and a value that would alias after truncation — are dropped.
    if key_code(0xA7).is_some()
        || key_code(0xB0).is_some()
        || key_code(0).is_some()
        || key_code(0x1_00A8).is_some()
    {
        return TestResult::Fail("unmapped notify values must not classify");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/samsung-hotkey", smoke_samsung_hotkey_defs);

fn smoke_samsung_hotkey_notify_pairs() -> TestResult {
    let backend = FakeBackend::new();
    if !driver::on_notify(&backend, 0xAA) {
        return TestResult::Fail("mapped hotkey must report");
    }
    if backend.keys.load(Ordering::Relaxed) != 2
        || backend.last_key.load(Ordering::Relaxed) != (u32::from(KEY_BRIGHTNESSUP) << 1)
    {
        return TestResult::Fail("hotkey must report press+release, release last");
    }
    if driver::on_notify(&backend, 0x80) {
        return TestResult::Fail("unmapped notify must not report");
    }
    if backend.keys.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("unmapped notify must report nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/samsung-hotkey",
    smoke_samsung_hotkey_notify_pairs
);
