// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared definitions for the ACPI lid/buttons input leaf (both
//! builds). No kernel dependencies: the builtin backend (AML +
//! `narf-input` direct) and the module backend (KABI exports) read
//! the same table.
//!
//! Spec: ACPI 6.5 §9.4.1 (Control-Method Lid Device, `PNP0C0D`,
//! `_LID` returns 0 closed / 1 open, Notify 0x80 = state changed)
//! and §9.5 (Control-Method Power/Sleep Buttons, `PNP0C0C` /
//! `PNP0C0E`, Notify 0x80 = press). Linux reports these as
//! `SW_LID` (1 = closed) and `KEY_POWER` / `KEY_SLEEP`
//! press+release pairs (`drivers/acpi/button.c`); NARF's input core
//! uses the same evdev codes (`narf_input::sw::SW_LID`,
//! `KeyCode::Power`/`Sleep`).

/// Which ACPI device a probe/notify belongs to. The discriminant is
/// the notify-handler cookie in the module build, so it is part of
/// the driver's internal ABI — do not renumber.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Kind {
    Lid = 0,
    PowerButton = 1,
    SleepButton = 2,
}

impl Kind {
    /// Decode a notify cookie. Unknown cookies are ignored by the
    /// caller rather than guessed at.
    pub fn from_cookie(cookie: u64) -> Option<Self> {
        match cookie {
            0 => Some(Kind::Lid),
            1 => Some(Kind::PowerButton),
            2 => Some(Kind::SleepButton),
            _ => None,
        }
    }

    /// The ACPI HID this kind binds to.
    pub fn hid(self) -> &'static str {
        match self {
            Kind::Lid => "PNP0C0D",
            Kind::PowerButton => "PNP0C0C",
            Kind::SleepButton => "PNP0C0E",
        }
    }

    /// The evdev key code a button press reports (`KEY_POWER` /
    /// `KEY_SLEEP`); `None` for the lid, which is a switch.
    pub fn key_code(self) -> Option<u16> {
        match self {
            Kind::Lid => None,
            Kind::PowerButton => Some(KEY_POWER),
            Kind::SleepButton => Some(KEY_SLEEP),
        }
    }
}

/// Every kind, in probe order.
pub const KINDS: [Kind; 3] = [Kind::Lid, Kind::PowerButton, Kind::SleepButton];

/// HID table for `narf_register_acpi_driver`: NUL-separated, in
/// [`KINDS`] order.
pub const HIDS: &[u8] = b"PNP0C0D\0PNP0C0C\0PNP0C0E\0";

/// Classify a HID string. Exact match only — ACPI HIDs are
/// canonical uppercase in the namespace.
pub fn classify_hid(hid: &str) -> Option<Kind> {
    KINDS.into_iter().find(|k| k.hid() == hid)
}

/// Input sink name registered with the input-report KABI (module
/// build). Exclusive across modules: a second module registering
/// this name is refused `-EBUSY` by the kernel registry.
pub const INPUT_NAME: &[u8] = b"acpi-lid-buttons";

/// ACPI driver name in the ACPI registry (module build). One ACPI
/// driver per module, so all three HIDs ride this one registration
/// and the probe classifies each matched device by HID lookup.
pub const DRIVER_NAME: &[u8] = b"acpi-input";

/// Notify value meaning "lid state changed" (§9.4.1) / "button
/// pressed" (§9.5). Every other notify value is ignored.
pub const NOTIFY_EVENT: u64 = 0x80;

/// Linux evdev `KEY_POWER`.
pub const KEY_POWER: u16 = 116;
/// Linux evdev `KEY_SLEEP`.
pub const KEY_SLEEP: u16 = 142;
/// Linux evdev `SW_LID` (1 = lid closed).
pub const SW_LID: u16 = 0x00;
