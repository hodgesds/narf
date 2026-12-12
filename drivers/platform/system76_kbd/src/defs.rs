// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2023 System76
// Linux sources for portions of this file:
// - drivers/platform/x86/system76_acpi.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc6/drivers/platform/x86/system76_acpi.c
//   Original authors: System76
// Modified for NARF. Attribution updated 2026-12-12.

//! Shared definitions for the System76 keyboard-backlight LED (both
//! builds).
//!
//! The ACPI HID, the AML method names the driver evaluates on the
//! `17761776` device, the LED name, the brightness and colour tables,
//! and the notify values, all from Linux `system76_acpi.c`. No kernel
//! dependencies: the built-in `system76_acpi.rs` re-exports the HID,
//! and the module build reads everything here.

/// The System76 ACPI device HID (`device_ids[]`).
pub const SYSTEM76_ACPI_HID: &str = "17761776";

/// The HID table as one NUL-separated buffer, for the module build's
/// `narf_register_acpi_driver` call. Its contents must match
/// [`SYSTEM76_ACPI_HID`] (checked by a host test).
pub const HIDS: &[u8] = b"17761776\0";

/// Linux LED class name of the keyboard backlight (`kb_led.name`).
pub const KBD_LED_NAME: &str = "system76_acpi::kbd_backlight";

/// AML method names, evaluated relative to the `17761776` device
/// (Linux passes them to `acpi_evaluate_integer` with the device
/// handle). Each is a four-character ACPI name segment.
pub type MethodName = [u8; 4];

/// `INIT`: called once at probe; a non-zero result fails the probe.
pub const INIT: MethodName = *b"INIT";
/// `FINI`: called once at remove.
pub const FINI: MethodName = *b"FINI";
/// `GKBK`: keyboard-backlight kind (new firmware interface). Its
/// presence selects `GKBB`/`SKBB` over `GKBL`/`SKBL`.
pub const GKBK: MethodName = *b"GKBK";
/// `GKBB`: read the keyboard brightness (new interface).
pub const GKBB: MethodName = *b"GKBB";
/// `SKBB`: write the keyboard brightness (new interface).
pub const SKBB: MethodName = *b"SKBB";
/// `GKBL`: read the keyboard brightness (old interface).
pub const GKBL: MethodName = *b"GKBL";
/// `SKBL`: write the keyboard brightness (old interface).
pub const SKBL: MethodName = *b"SKBL";
/// `SKBC`: write the keyboard colour (24-bit RGB). On the old
/// interface its presence marks an RGB keyboard.
pub const SKBC: MethodName = *b"SKBC";

/// `kb_levels[]`: the brightness steps the up/down hotkeys walk.
pub const KB_LEVELS: [u32; 6] = [48, 72, 96, 144, 192, 255];

/// `kb_colors[]`: the colours the colour hotkey cycles through, in
/// 24-bit RGB.
pub const KB_COLORS: [u32; 7] = [
    0xFF_FFFF, 0x00_00FF, 0xFF_0000, 0xFF_00FF, 0x00_FF00, 0x00_FFFF, 0xFF_FF00,
];

/// The colour an RGB keyboard is set to at probe (`kb_color =
/// 0xffffff`).
pub const KB_COLOR_WHITE: u32 = 0xFF_FFFF;

/// The brightness the toggle hotkey restores when the firmware gave
/// none (`kb_toggle_brightness = 72`, new interface and old RGB).
pub const KB_TOGGLE_DEFAULT: u32 = 72;

/// Classdev maximum for the new interface and RGB keyboards.
pub const KB_MAX_FULL: u32 = 255;

/// Classdev maximum for a white keyboard on the old interface.
pub const KB_MAX_OLD_WHITE: u32 = 5;

/// `system76_notify` values (`ACPI_DEVICE_NOTIFY`).
pub mod notify {
    /// The firmware changed the brightness; re-read it.
    pub const HARDWARE: u64 = 0x80;
    /// Toggle hotkey.
    pub const TOGGLE: u64 = 0x81;
    /// Brightness-down hotkey.
    pub const DOWN: u64 = 0x82;
    /// Brightness-up hotkey.
    pub const UP: u64 = 0x83;
    /// Colour-cycle hotkey.
    pub const COLOR: u64 = 0x84;
    /// Screen-lock key (an input event in Linux; not handled here).
    pub const SCREEN_LOCK: u64 = 0x85;
}

/// Longest device path the module stores (bytes). ACPI paths are
/// four-character segments joined by `.`; 120 bytes is 24 levels deep.
pub const DEVICE_PATH_MAX: usize = 120;

/// Longest method path: the device path, a `.` and a four-character
/// name.
pub const METHOD_PATH_MAX: usize = DEVICE_PATH_MAX + 1 + 4;

/// Join `device` and `method` as `<device>.<method>` into `out`.
/// Returns the length written, or `None` for an empty or over-long
/// device path. Panic-free (no slicing), so the module build can use
/// it.
pub fn method_path(
    device: &[u8],
    method: &MethodName,
    out: &mut [u8; METHOD_PATH_MAX],
) -> Option<usize> {
    if device.is_empty() || device.len() > DEVICE_PATH_MAX {
        return None;
    }
    // `out` holds `DEVICE_PATH_MAX + 5` bytes, so every byte fits.
    for (slot, byte) in out
        .iter_mut()
        .zip(device.iter().chain(b".".iter()).chain(method.iter()))
    {
        *slot = *byte;
    }
    Some(device.len() + 1 + method.len())
}
