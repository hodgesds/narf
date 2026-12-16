// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared notify logic for the ThinkPad HKEY input leaf (both
//! builds).
//!
//! The two backends — builtin (`builtin.rs`, `narf-input` direct
//! plus the mic-mute LED re-assert) and module
//! (`module_probe.rs`, input-report KABI) — implement
//! [`Backend`]; everything else is shared: the HKEY decode
//! dispatch and the press+release pairing. An Fn-key notify is a
//! momentary event with no release notify, so the release is
//! synthesized immediately, like Linux's
//! `hotkey_inputdev_send_key()` autorelease.
//!
//! Dock/tablet arms report no input event today — that is the
//! facade behavior this leaf preserves, not a module-build
//! shortcut: dock-in is counted through the backend hook, tablet
//! transitions are decoded and dropped until the platform event
//! bus wiring lands.

use crate::defs::{self, HkeyEvent};

/// How one build reaches the input core and the LED leaf.
pub trait Backend {
    /// Report a key edge. `Err(())` when the sink refused (module
    /// build: stale generation / no sink; builtin: never).
    fn report_key(&self, code: u16, pressed: bool) -> Result<(), ()>;
    /// An Fn-range notify arrived (mapped or not) — the count the
    /// facade's `hotkey_count` has always reported.
    fn fn_key_seen(&self);
    /// A dock-in notify arrived.
    fn dock_in(&self);
    /// The 0x60C0 mic-mute LED sync notify arrived: firmware says
    /// the mic-mute LED may be out of sync. The builtin backend
    /// re-asserts the last state the LED driver wrote; the module
    /// backend cannot (no cross-module LED-set export yet — see
    /// `Cargo.toml` remainder) and leaves the default no-op.
    fn mic_mute_led_sync(&self) {}
}

/// One HKEY notify value, dispatched through the shared decode.
pub fn on_notify<B: Backend>(backend: &B, value: u32) {
    match defs::decode_hkey_event(value) {
        HkeyEvent::FnKey { code } => {
            backend.fn_key_seen();
            if let Some(key) = defs::key_code(code) {
                let _ = backend.report_key(key, true);
                let _ = backend.report_key(key, false);
            }
        }
        HkeyEvent::DockIn => backend.dock_in(),
        HkeyEvent::DockOut => {}
        HkeyEvent::TabletEnter | HkeyEvent::TabletExit => {
            // Route to platform event bus in Wave 16.
        }
        HkeyEvent::MicMuteLed => backend.mic_mute_led_sync(),
        HkeyEvent::Unknown { .. } => {}
    }
}
