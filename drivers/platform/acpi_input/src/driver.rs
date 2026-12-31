// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared notify state machine for the ACPI lid/buttons input leaf
//! (both builds).
//!
//! The two backends — builtin (`builtin.rs`, AML + `narf-input`
//! direct) and module (`module_probe.rs`, KABI exports) — implement
//! [`Backend`]; everything else is shared: the lid state cache and
//! its dedup, the button press+release pairing, and the notify
//! value filter. A convertible with two lid devices shares the one
//! cache: the last transition reported wins, which matches the
//! single `SW_LID` switch consumers read (Linux creates one input
//! device per lid; NARF's switch ring is global, so one cache is
//! the honest model until per-device switches exist).

use core::sync::atomic::{AtomicU8, Ordering};

use crate::defs::{Kind, NOTIFY_EVENT, SW_LID};

/// How one build reaches AML and the input core.
pub trait Backend {
    /// Report a key edge. `Err(())` when the sink refused (module
    /// build: stale generation / no sink; builtin: never).
    fn report_key(&self, code: u16, pressed: bool) -> Result<(), ()>;
    /// Report a switch's new absolute state.
    fn report_switch(&self, code: u16, on: bool) -> Result<(), ()>;
    /// Evaluate `<lid_path>._LID`: `Some(true)` closed,
    /// `Some(false)` open, `None` when `_LID` is missing or
    /// returns a non-{0,1} value (state unknown — report nothing
    /// rather than guess, the `lid.rs` rule).
    fn read_lid_closed(&self, lid_path: &str) -> Option<bool>;
    /// Whether the buttons are suspended (`button->suspended`): a press then
    /// only wakes the system. A loadable module is not told of a suspend; the
    /// kernel keeps such a press from it.
    fn suspended(&self) -> bool {
        false
    }
}

/// Cached lid state: 0 unknown, 1 open, 2 closed. A `u8` atomic so
/// notify context needs no lock and no allocation.
static LID_STATE: AtomicU8 = AtomicU8::new(0);

/// Report the lid's current state if it differs from the cache
/// (including the first known state after unknown). Returns
/// whether an event was reported. Used at probe (prime) and on
/// every lid notify (re-read `_LID`, the `lid.rs` loop-closing
/// rule: the notify says "changed", `_LID` says to what).
pub fn refresh_lid<B: Backend>(backend: &B, lid_path: &str) -> bool {
    let Some(closed) = backend.read_lid_closed(lid_path) else {
        return false;
    };
    let code = if closed { 2 } else { 1 };
    if LID_STATE.swap(code, Ordering::AcqRel) == code {
        return false;
    }
    // The cache moves even if the report fails (module sink gone):
    // a later refresh re-reads `_LID` and the kernel-side sink
    // dedups, so no edge is lost that a live sink would have seen
    // twice — and a dead sink sees nothing either way.
    backend.report_switch(SW_LID, closed).is_ok()
}

/// One ACPI notify for `kind` on the device at `path`. Only
/// Notify(0x80) is an event; every other value is firmware noise
/// for this driver. Buttons report a press+release pair (a
/// control-method button has no release notify — Linux synthesizes
/// the same pair, `acpi_button_notify`), and nothing while suspended.
pub fn on_notify<B: Backend>(backend: &B, kind: Kind, path: &str, value: u64) {
    if value != NOTIFY_EVENT {
        return;
    }
    match kind.key_code() {
        Some(_) if backend.suspended() => {}
        Some(code) => {
            let _ = backend.report_key(code, true);
            let _ = backend.report_key(code, false);
        }
        None => {
            refresh_lid(backend, path);
        }
    }
}

/// Reset the lid cache for tests.
#[doc(hidden)]
#[cfg(any(test, feature = "kernel-test"))]
pub fn __reset_for_test() {
    LID_STATE.store(0, Ordering::Release);
}
