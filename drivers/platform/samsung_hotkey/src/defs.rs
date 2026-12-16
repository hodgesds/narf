// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared definitions for the Samsung hotkey input leaf (both
//! builds). No kernel dependencies: the builtin backend
//! (`narf-input` direct) and the module backend (input-report
//! KABI) read the same table.
//!
//! The Samsung platform device (`SAM0002`, or `SECL0001` /
//! `SECL0015` on newer firmware) fires ACPI notifies carrying the
//! hotkey event code directly. The code→key map is the sparse
//! keymap Linux's `drivers/platform/x86/samsung-laptop.c`
//! (`samsung_keymap[]`) defines, expressed in evdev `KEY_*` codes
//! — the same codes `narf_input::KeyCode` carries as discriminants
//! and the input-report KABI validates through
//! `KeyCode::from_evdev`.

/// ACPI HIDs of the Samsung platform device, in probe order.
pub const HIDS_LIST: [&str; 3] = ["SAM0002", "SECL0001", "SECL0015"];

/// HID table for `narf_register_acpi_driver`: NUL-separated, in
/// [`HIDS_LIST`] order.
pub const HIDS: &[u8] = b"SAM0002\0SECL0001\0SECL0015\0";

/// Input sink name registered with the input-report KABI (module
/// build). Exclusive across modules: a second module registering
/// this name is refused `-EBUSY` by the kernel registry.
pub const INPUT_NAME: &[u8] = b"samsung-hotkey";

/// ACPI driver name in the ACPI registry (module build).
pub const DRIVER_NAME: &[u8] = b"samsung-hotkey";

/// Linux evdev `KEY_WLAN`.
pub const KEY_WLAN: u16 = 238;
/// Linux evdev `KEY_TOUCHPAD_TOGGLE`.
pub const KEY_TOUCHPAD_TOGGLE: u16 = 530;
/// Linux evdev `KEY_BRIGHTNESSUP`.
pub const KEY_BRIGHTNESSUP: u16 = 225;
/// Linux evdev `KEY_BRIGHTNESSDOWN`.
pub const KEY_BRIGHTNESSDOWN: u16 = 224;
/// Linux evdev `KEY_SLEEP`.
pub const KEY_SLEEP: u16 = 142;
/// Linux evdev `KEY_MUTE`.
pub const KEY_MUTE: u16 = 113;
/// Linux evdev `KEY_VOLUMEDOWN`.
pub const KEY_VOLUMEDOWN: u16 = 114;
/// Linux evdev `KEY_VOLUMEUP`.
pub const KEY_VOLUMEUP: u16 = 115;

/// Hotkey notify value → evdev key code. Reference:
/// `samsung-laptop.c::samsung_keymap[]` sparse keymap.
pub const KEYMAP: [(u32, u16); 8] = [
    (0xA8, KEY_WLAN),            // Fn+F9 wireless toggle
    (0xA9, KEY_TOUCHPAD_TOGGLE), // Fn+F5 touchpad
    (0xAA, KEY_BRIGHTNESSUP),
    (0xAB, KEY_BRIGHTNESSDOWN),
    (0xAC, KEY_SLEEP), // Fn+F12
    (0xAD, KEY_MUTE),
    (0xAE, KEY_VOLUMEDOWN),
    (0xAF, KEY_VOLUMEUP),
];

/// Map a Samsung hotkey notify value to its evdev key code.
/// Unmapped values are `None` — dropped, never reported as an
/// unknown key (the Linux sparse-keymap rule).
pub fn key_code(value: u64) -> Option<u16> {
    KEYMAP
        .iter()
        .find(|(code, _)| u64::from(*code) == value)
        .map(|(_, key)| *key)
}
