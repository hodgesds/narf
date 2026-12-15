// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Builtin backend: AML + `narf-input` called directly.
//!
//! Registration is lazy: the namespace is walked once, and only
//! devices that exist get a notify subscription (and only a lid
//! gets its state primed). A machine with none of the three HIDs
//! allocates nothing and subscribes to nothing. This leaf is
//! additive to `drivers/platform/src/lid.rs` + `buttons.rs`, which
//! keep the power-service subscribers and the s2idle wake latch —
//! both subscribe to the same notifies; this one only reports the
//! input events Linux would (`SW_LID`, `KEY_POWER`, `KEY_SLEEP`).

extern crate alloc;

use core::sync::atomic::{AtomicBool, Ordering};

use narf_aml::eval::evaluate_method;
use narf_aml::find_all_devices_by_hid;
use narf_aml::sync::register_notify_handler;
use narf_input::{push_global, push_key, InputEvent, KeyCode, SwitchEvent};

use crate::defs::{Kind, KINDS};
use crate::driver::{self, Backend};

/// The builtin backend: direct kernel calls.
#[derive(Debug)]
pub struct BuiltinBackend;

impl Backend for BuiltinBackend {
    fn report_key(&self, code: u16, pressed: bool) -> Result<(), ()> {
        push_key(KeyCode::from_evdev(code), pressed);
        Ok(())
    }

    fn report_switch(&self, code: u16, on: bool) -> Result<(), ()> {
        push_global(InputEvent::Switch(SwitchEvent { code, on }));
        Ok(())
    }

    fn read_lid_closed(&self, lid_path: &str) -> Option<bool> {
        let path = alloc::format!("{lid_path}._LID");
        match evaluate_method(&path, &[]).ok()?.as_integer() {
            0 => Some(true),
            1 => Some(false),
            _ => None,
        }
    }
}

/// The single builtin backend instance.
static BACKEND: BuiltinBackend = BuiltinBackend;

/// Registration runs once, however many times the facade calls it.
static REGISTERED: AtomicBool = AtomicBool::new(false);

fn lid_notify(target: &str, value: u64) {
    driver::on_notify(&BACKEND, Kind::Lid, target, value);
}

fn power_notify(target: &str, value: u64) {
    driver::on_notify(&BACKEND, Kind::PowerButton, target, value);
}

fn sleep_notify(target: &str, value: u64) {
    driver::on_notify(&BACKEND, Kind::SleepButton, target, value);
}

/// Walk the namespace for the three HIDs, subscribe to each
/// device's notifies, and prime the lid switch with its boot-time
/// state so a consumer joining late reads the truth instead of
/// waiting for the first transition.
pub fn register() {
    if REGISTERED.swap(true, Ordering::AcqRel) {
        return;
    }
    for kind in KINDS {
        for dev in find_all_devices_by_hid(kind.hid()) {
            let handler: fn(&str, u64) = match kind {
                Kind::Lid => lid_notify,
                Kind::PowerButton => power_notify,
                Kind::SleepButton => sleep_notify,
            };
            register_notify_handler(&dev.path, handler);
            if kind == Kind::Lid {
                driver::refresh_lid(&BACKEND, &dev.path);
            }
        }
    }
}
