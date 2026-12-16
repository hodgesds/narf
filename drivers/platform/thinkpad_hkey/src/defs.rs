// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared definitions for the ThinkPad HKEY input leaf (both
//! builds). No kernel dependencies: the builtin backend
//! (`narf-input` direct) and the module backend (input-report
//! KABI) read the same decode and keymap.
//!
//! The HKEY device (`LEN0268` / `IBM0068` / `LEN0018`) exposes a
//! `_Q?? → HKEY` notify chain. Notify values live in specific
//! ranges:
//!
//! | Range         | Meaning                           |
//! |---------------|-----------------------------------|
//! | 0x1001..0x10FF | Fn+key hotkeys                  |
//! | 0x2xxx         | Tablet / lid state              |
//! | 0x3xxx         | Thermal event (TZ / fan)        |
//! | 0x4010 / 4011  | Dock in / out                   |
//! | 0x6020         | Tablet mode (Yoga)              |
//! | 0x60C0         | Mic-mute LED sync               |
//!
//! Reference: Linux `drivers/platform/x86/thinkpad_acpi.c`
//! `tp_features` enum + notify handler `hotkey_notify_hotkey()`.
//! Key codes are evdev `KEY_*` values — the same codes
//! `narf_input::KeyCode` carries as discriminants and the
//! input-report KABI validates through `KeyCode::from_evdev`.

/// ACPI HIDs of the HKEY device, in probe order: `LEN0268`
/// (newer ThinkPad, post-2010), `IBM0068` (older, pre-2010),
/// `LEN0018` (some ultrabooks). Reference:
/// `thinkpad_acpi.c::tpacpi_acpi_driver_init()`.
pub const HIDS_LIST: [&str; 3] = ["LEN0268", "IBM0068", "LEN0018"];

/// HID table for `narf_register_acpi_driver`: NUL-separated, in
/// [`HIDS_LIST`] order.
pub const HIDS: &[u8] = b"LEN0268\0IBM0068\0LEN0018\0";

/// Input sink name registered with the input-report KABI (module
/// build). Exclusive across modules: a second module registering
/// this name is refused `-EBUSY` by the kernel registry.
pub const INPUT_NAME: &[u8] = b"thinkpad-hkey";

/// ACPI driver name in the ACPI registry (module build).
pub const DRIVER_NAME: &[u8] = b"thinkpad-hkey";

// ── HKEY notify-value ranges ───────────────────────────────────────

/// Hotkey range: 0x1001 to 0x10FF — Fn + function key combos.
/// Reference: `thinkpad_acpi.c::TP_ACPI_HOTKEYSCAN_FNF1` etc.
pub const HKEY_FN_RANGE_LO: u32 = 0x1001;
pub const HKEY_FN_RANGE_HI: u32 = 0x10FF;

/// Dock connect/disconnect notify values.
/// Reference: `thinkpad_acpi.c` dock probe notify filter.
pub const HKEY_DOCK_IN: u32 = 0x4010;
pub const HKEY_DOCK_OUT: u32 = 0x4011;

/// Tablet-mode (Yoga) enter/exit.
/// Reference: `thinkpad_acpi.c::TP_ACPI_WGSV_GET_TABLET_SW`.
pub const HKEY_TABLET_ENTER: u32 = 0x6020;
pub const HKEY_TABLET_EXIT: u32 = 0x6021;

/// Mic-mute LED sync notification.
/// Reference: `thinkpad_acpi.c` notify 0x60C0 micmute-led handler.
pub const HKEY_MIC_MUTE_LED: u32 = 0x60C0;

// ── Evdev key codes ────────────────────────────────────────────────

/// Linux evdev `KEY_BRIGHTNESSUP`.
pub const KEY_BRIGHTNESSUP: u16 = 225;
/// Linux evdev `KEY_BRIGHTNESSDOWN`.
pub const KEY_BRIGHTNESSDOWN: u16 = 224;
/// Linux evdev `KEY_VOLUMEUP`.
pub const KEY_VOLUMEUP: u16 = 115;
/// Linux evdev `KEY_VOLUMEDOWN`.
pub const KEY_VOLUMEDOWN: u16 = 114;
/// Linux evdev `KEY_MUTE`.
pub const KEY_MUTE: u16 = 113;
/// Linux evdev `KEY_MICMUTE` — distinct from speaker mute.
pub const KEY_MICMUTE: u16 = 248;
/// Linux evdev `KEY_WLAN`.
pub const KEY_WLAN: u16 = 238;
/// Linux evdev `KEY_KBDILLUMTOGGLE`.
pub const KEY_KBDILLUMTOGGLE: u16 = 228;
/// Linux evdev `KEY_KBDILLUMDOWN`.
pub const KEY_KBDILLUMDOWN: u16 = 229;
/// Linux evdev `KEY_KBDILLUMUP`.
pub const KEY_KBDILLUMUP: u16 = 230;

// ── HKEY decode ────────────────────────────────────────────────────

/// Decoded ThinkPad HKEY hotkey event.
///
/// Reference: `thinkpad_acpi.c::tp_acpi_hkey_event` enum + keymap
/// tables.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HkeyEvent {
    /// Fn+key hotkey. `code` is the raw HKEY notify value.
    FnKey { code: u32 },
    /// Dock connected.
    DockIn,
    /// Dock disconnected.
    DockOut,
    /// Entered tablet mode.
    TabletEnter,
    /// Exited tablet mode (laptop mode).
    TabletExit,
    /// Mic-mute LED synchronisation.
    MicMuteLed,
    /// Unknown / unhandled notify value.
    Unknown { value: u32 },
}

/// Decode a raw HKEY notify value into a [`HkeyEvent`].
///
/// Reference: `thinkpad_acpi.c::hotkey_notify_hotkey()` — the
/// notify handler dispatches on the integer value received from
/// the HKEY ACPI notify.
pub fn decode_hkey_event(value: u32) -> HkeyEvent {
    match value {
        HKEY_DOCK_IN => HkeyEvent::DockIn,
        HKEY_DOCK_OUT => HkeyEvent::DockOut,
        HKEY_TABLET_ENTER => HkeyEvent::TabletEnter,
        HKEY_TABLET_EXIT => HkeyEvent::TabletExit,
        HKEY_MIC_MUTE_LED => HkeyEvent::MicMuteLed,
        v if (HKEY_FN_RANGE_LO..=HKEY_FN_RANGE_HI).contains(&v) => HkeyEvent::FnKey { code: v },
        other => HkeyEvent::Unknown { value: other },
    }
}

/// Map a ThinkPad HKEY Fn-key notify value to its evdev key code.
/// Unmapped Fn values are `None` — counted by the caller, never
/// reported as an unknown key.
///
/// Reference: `thinkpad_acpi.c` `hotkey_map` — `tp_acpi_hkey_event`
/// sparse keymap.
///
/// | HKEY  | Key meaning          | Linux KEY_*           |
/// |-------|----------------------|-----------------------|
/// | 0x1004 | Brightness Up       | KEY_BRIGHTNESSUP (225)|
/// | 0x1005 | Brightness Down     | KEY_BRIGHTNESSDOWN    |
/// | 0x1011 | Volume Up           | KEY_VOLUMEUP          |
/// | 0x1012 | Volume Down         | KEY_VOLUMEDOWN        |
/// | 0x1013 | Mute                | KEY_MUTE              |
/// | 0x100B | Mic-Mute            | KEY_MICMUTE (synonyms KEY_F20) |
/// | 0x1014 | ThinkVantage        | KEY_VENDOR            |
/// | 0x1015 | Fn+F5 wireless      | KEY_WLAN              |
/// | 0x1009 | Fn+F9               | KEY_CONFIG            |
/// | 0x101B | Keyboard backlight  | KEY_KBDILLUMTOGGLE    |
pub fn key_code(hkey: u32) -> Option<u16> {
    match hkey {
        0x1004 => Some(KEY_BRIGHTNESSUP),
        0x1005 => Some(KEY_BRIGHTNESSDOWN),
        0x1011 => Some(KEY_VOLUMEUP),
        0x1012 => Some(KEY_VOLUMEDOWN),
        0x1013 => Some(KEY_MUTE),
        0x100B => Some(KEY_MICMUTE), // KEY_MICMUTE — distinct
        // from speaker mute (was conflated with KEY_MUTE).
        0x1015 => Some(KEY_WLAN),
        0x101B => Some(KEY_KBDILLUMTOGGLE),
        0x1016 => Some(KEY_KBDILLUMDOWN),
        0x1017 => Some(KEY_KBDILLUMUP),
        _ => None,
    }
}
