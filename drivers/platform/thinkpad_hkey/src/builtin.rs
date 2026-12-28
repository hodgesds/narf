// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Builtin backend: `narf-input` called directly, mic-mute LED
//! re-asserted through the thinkpad_led leaf.
//!
//! Registration is lazy: the namespace is walked once, and only
//! devices that exist get a notify subscription. A machine with
//! no HKEY device subscribes to nothing. The facade
//! (`drivers/platform/src/thinkpad_acpi.rs`) calls [`register`]
//! from its registry dispatch and keeps the fan/battery surface.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_aml::find_all_devices_by_hid;
use narf_aml::sync::register_notify_handler_in_domain;
use narf_input::{push_key, KeyCode};

use crate::defs::HIDS_LIST;
use crate::driver::{self, Backend};

/// The builtin backend: direct kernel calls.
#[derive(Debug)]
pub struct BuiltinBackend;

impl Backend for BuiltinBackend {
    fn report_key(&self, code: u16, pressed: bool) -> Result<(), ()> {
        push_key(KeyCode::from_evdev(code), pressed);
        Ok(())
    }

    fn fn_key_seen(&self) {
        HOTKEY_COUNT.fetch_add(1, Ordering::Relaxed);
    }

    fn dock_in(&self) {
        DOCK_IN_COUNT.fetch_add(1, Ordering::Relaxed);
    }

    fn mic_mute_led_sync(&self) {
        // 0x60C0: firmware says the mic-mute LED may be out of
        // sync — re-assert the last state the LED driver wrote.
        // The audio mic-mute feed replaces this cache read when
        // it lands; do not invent a feed here.
        let _ = narf_drivers_platform_thinkpad_led::builtin::set_micmute(
            narf_drivers_platform_thinkpad_led::builtin::micmute_state(),
        );
    }
}

/// The single builtin backend instance.
static BACKEND: BuiltinBackend = BuiltinBackend;

static HOTKEY_COUNT: AtomicU32 = AtomicU32::new(0);
static DOCK_IN_COUNT: AtomicU32 = AtomicU32::new(0);

/// Registration runs once, however many times the facade calls it.
static REGISTERED: AtomicBool = AtomicBool::new(false);

fn notify(_target: &str, value: u64) {
    handle_notify(value as u32);
}

/// Dispatch one HKEY notify value through the shared logic. This
/// is the production notify path, also driven directly by the
/// facade's `handle_hkey_notify`.
pub fn handle_notify(value: u32) {
    driver::on_notify(&BACKEND, value);
}

/// Number of HKEY Fn-key events dispatched since init.
pub fn hotkey_count() -> u32 {
    HOTKEY_COUNT.load(Ordering::Relaxed)
}

/// Number of dock-connected events dispatched since init.
pub fn dock_in_count() -> u32 {
    DOCK_IN_COUNT.load(Ordering::Relaxed)
}

/// Walk the namespace for the HKEY HIDs and subscribe to each
/// device's notifies.
pub fn register() {
    if REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    for hid in HIDS_LIST {
        for dev in find_all_devices_by_hid(hid) {
            register_notify_handler_in_domain(&dev.path, notify, narf_aml::DomainId::DRIVER_3);
        }
    }
}

/// Reset driver state for tests.
#[doc(hidden)]
pub fn __test_reset() {
    HOTKEY_COUNT.store(0, Ordering::Relaxed);
    DOCK_IN_COUNT.store(0, Ordering::Relaxed);
}
