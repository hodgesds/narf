// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared notify logic for the Samsung hotkey input leaf (both
//! builds).
//!
//! The two backends — builtin (`builtin.rs`, `narf-input` direct)
//! and module (`module_probe.rs`, input-report KABI) — implement
//! [`Backend`]; everything else is shared: the keymap lookup and
//! the press+release pairing. A Samsung hotkey notify is a
//! momentary event with no release notify, so the release is
//! synthesized immediately, like Linux's sparse-keymap handling
//! (`samsung_acpi_notify` → `sparse_keymap_report_event` with
//! autorelease).

use crate::defs;

/// How one build reaches the input core.
pub trait Backend {
    /// Report a key edge. `Err(())` when the sink refused (module
    /// build: stale generation / no sink; builtin: never).
    fn report_key(&self, code: u16, pressed: bool) -> Result<(), ()>;
}

/// One ACPI notify on the Samsung platform device. Returns
/// whether the value was a mapped hotkey (and a press+release
/// pair was reported); unmapped values are dropped.
pub fn on_notify<B: Backend>(backend: &B, value: u64) -> bool {
    let Some(code) = defs::key_code(value) else {
        return false;
    };
    let _ = backend.report_key(code, true);
    let _ = backend.report_key(code, false);
    true
}
