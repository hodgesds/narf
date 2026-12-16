// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `narf-drivers-platform-thinkpad-hkey`.
//!
//! Coverage (hardware-independent — QEMU has no HKEY device):
//! - Definitions: HID buffer ↔ HID list, decode ranges and
//!   boundaries, every keymap entry pins its evdev code,
//!   KEY_MICMUTE distinct from KEY_MUTE.
//! - Shared notify logic against a fake backend: a mapped Fn key
//!   reports a press+release pair and counts, an unmapped Fn key
//!   counts without reporting, dock-in and mic-mute-LED arms reach
//!   their backend hooks, unknown values do nothing.
//!
//! The module backend's KABI calls are exercised by the `.ko`
//! build (`cargo narf build build-module` compiles + `nm -u`
//! gate) and by the KABI-side smokes in `modules/src/kabi_input.rs`.

use core::sync::atomic::{AtomicU32, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::defs::{
    decode_hkey_event, key_code, HkeyEvent, HIDS, HIDS_LIST, KEY_BRIGHTNESSDOWN, KEY_BRIGHTNESSUP,
    KEY_KBDILLUMDOWN, KEY_KBDILLUMTOGGLE, KEY_KBDILLUMUP, KEY_MICMUTE, KEY_MUTE, KEY_VOLUMEDOWN,
    KEY_VOLUMEUP, KEY_WLAN,
};
use crate::driver::{self, Backend};

/// Fake backend: key reports and hook calls are counted; the last
/// key is recorded packed (`code << 1 | pressed`, `u32::MAX` =
/// none).
struct FakeBackend {
    keys: AtomicU32,
    last_key: AtomicU32,
    fn_seen: AtomicU32,
    dock_ins: AtomicU32,
    mic_syncs: AtomicU32,
}

impl FakeBackend {
    const fn new() -> Self {
        Self {
            keys: AtomicU32::new(0),
            last_key: AtomicU32::new(u32::MAX),
            fn_seen: AtomicU32::new(0),
            dock_ins: AtomicU32::new(0),
            mic_syncs: AtomicU32::new(0),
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

    fn fn_key_seen(&self) {
        self.fn_seen.fetch_add(1, Ordering::Relaxed);
    }

    fn dock_in(&self) {
        self.dock_ins.fetch_add(1, Ordering::Relaxed);
    }

    fn mic_mute_led_sync(&self) {
        self.mic_syncs.fetch_add(1, Ordering::Relaxed);
    }
}

fn smoke_thinkpad_hkey_defs() -> TestResult {
    // HID buffer is the HID list, NUL-separated, in order.
    let mut expected = [0u8; 24];
    let mut pos = 0;
    for hid in HIDS_LIST {
        expected[pos..pos + hid.len()].copy_from_slice(hid.as_bytes());
        pos += hid.len() + 1;
    }
    if HIDS != &expected[..pos] {
        return TestResult::Fail("HID buffer must match the HID list");
    }
    // Decode: range boundaries and the named arms.
    if decode_hkey_event(0x1001) != (HkeyEvent::FnKey { code: 0x1001 })
        || decode_hkey_event(0x10FF) != (HkeyEvent::FnKey { code: 0x10FF })
        || decode_hkey_event(0x1000) != (HkeyEvent::Unknown { value: 0x1000 })
        || decode_hkey_event(0x1100) != (HkeyEvent::Unknown { value: 0x1100 })
        || decode_hkey_event(0x4010) != HkeyEvent::DockIn
        || decode_hkey_event(0x4011) != HkeyEvent::DockOut
        || decode_hkey_event(0x6020) != HkeyEvent::TabletEnter
        || decode_hkey_event(0x6021) != HkeyEvent::TabletExit
        || decode_hkey_event(0x60C0) != HkeyEvent::MicMuteLed
    {
        return TestResult::Fail("HKEY decode must match the notify ranges");
    }
    // Keymap pins: evdev codes are the Linux KEY_* values, and
    // mic-mute is distinct from speaker mute.
    if key_code(0x1004) != Some(KEY_BRIGHTNESSUP)
        || KEY_BRIGHTNESSUP != 225
        || key_code(0x1005) != Some(KEY_BRIGHTNESSDOWN)
        || KEY_BRIGHTNESSDOWN != 224
        || key_code(0x1011) != Some(KEY_VOLUMEUP)
        || KEY_VOLUMEUP != 115
        || key_code(0x1012) != Some(KEY_VOLUMEDOWN)
        || KEY_VOLUMEDOWN != 114
        || key_code(0x1013) != Some(KEY_MUTE)
        || KEY_MUTE != 113
        || key_code(0x100B) != Some(KEY_MICMUTE)
        || KEY_MICMUTE != 248
        || KEY_MICMUTE == KEY_MUTE
        || key_code(0x1015) != Some(KEY_WLAN)
        || KEY_WLAN != 238
        || key_code(0x101B) != Some(KEY_KBDILLUMTOGGLE)
        || KEY_KBDILLUMTOGGLE != 228
        || key_code(0x1016) != Some(KEY_KBDILLUMDOWN)
        || KEY_KBDILLUMDOWN != 229
        || key_code(0x1017) != Some(KEY_KBDILLUMUP)
        || KEY_KBDILLUMUP != 230
        || key_code(0x1001).is_some()
    {
        return TestResult::Fail("evdev codes must match Linux KEY_* values");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/thinkpad-hkey", smoke_thinkpad_hkey_defs);

fn smoke_thinkpad_hkey_notify_dispatch() -> TestResult {
    let backend = FakeBackend::new();
    // Mapped Fn key: press+release pair, counted once.
    driver::on_notify(&backend, 0x1004);
    if backend.keys.load(Ordering::Relaxed) != 2
        || backend.last_key.load(Ordering::Relaxed) != (u32::from(KEY_BRIGHTNESSUP) << 1)
        || backend.fn_seen.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("mapped Fn key must pulse and count");
    }
    // Unmapped Fn key: counted, nothing reported.
    driver::on_notify(&backend, 0x1001);
    if backend.keys.load(Ordering::Relaxed) != 2 || backend.fn_seen.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("unmapped Fn key must count without reporting");
    }
    // Dock / mic-mute-LED arms reach their hooks; dock-out,
    // tablet and unknown values do nothing.
    driver::on_notify(&backend, 0x4010);
    driver::on_notify(&backend, 0x60C0);
    driver::on_notify(&backend, 0x4011);
    driver::on_notify(&backend, 0x6020);
    driver::on_notify(&backend, 0x9999);
    if backend.dock_ins.load(Ordering::Relaxed) != 1
        || backend.mic_syncs.load(Ordering::Relaxed) != 1
        || backend.keys.load(Ordering::Relaxed) != 2
        || backend.fn_seen.load(Ordering::Relaxed) != 2
    {
        return TestResult::Fail("dock/mic-mute arms must reach hooks, others nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/thinkpad-hkey",
    smoke_thinkpad_hkey_notify_dispatch
);
