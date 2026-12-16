// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Samsung laptop platform driver.
//!
//! Covers Samsung Notebook 9 and Galaxy Book families via the SABI
//! (Samsung ACPI BIOS Interface) SMI invocation protocol.
//!
//! ## Features
//!
//! - SABI SMI invocation header encoding (0x5AA5 magic + class/function)
//! - Hotkey decode via ACPI notify events (dual-build leaf
//!   `drivers/platform/samsung_hotkey`, tracker #3944 lane E;
//!   this file delegates its hotkey half there)
//! - Backlight via ACPI `_BCM` (preferred) or SABI legacy fallback
//! - Performance mode (Quiet / Normal / Performance) via SABI
//! - USB charge in sleep mode
//!
//! ## Linux references (GPL-2.0-or-later)
//!
//! - `drivers/platform/x86/samsung-laptop.c`
//!   - `struct sabi_data` (line ~165) — SABI call structure.
//!   - `sabi_command()` (line ~300) — SMI invocation.
//!   - `samsung_laptop_brightness_*` (line ~540) — SABI backlight.
//!   - `samsung_keymap[]` (line ~730) — hotkey sparse keymap.
//! - `drivers/platform/x86/samsung-q10.c` — older Samsung Q10 variant.
//!
//! LINUX-GAP: SABI is only encoded here, never invoked: Linux finds the
//! `SwSmi@` signature in the F0000 BIOS segment, ioremaps the SABI
//! interface it points at and triggers it with an `outb` to the SMI port
//! (`sabi_command`), and refuses to load at all on an EFI boot
//! (`efi_enabled(EFI_BOOT)`). So `battery_life_extender` (SABI
//! `get/set_battery_life_extender`) is not provided. Galaxy Books' charge
//! limit goes through ACPI instead (`crate::samsung_galaxybook`).

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_input::KeyCode;

// ── SABI protocol constants ───────────────────────────────────────────

/// SABI magic header value — first two bytes of the SABI call buffer.
/// Reference: `samsung-laptop.c::SABI_HEADER_MAGIC` — 0x5AA5 (LE).
pub const SABI_MAGIC: u16 = 0x5AA5;

/// SABI function classes.
/// Reference: `samsung-laptop.c` class constants, line ~200.
pub const SABI_CLASS_POWER: u8 = 0x08;
pub const SABI_CLASS_BACKLIGHT: u8 = 0x10;
pub const SABI_CLASS_HOTKEY: u8 = 0x08;
pub const SABI_CLASS_PERF: u8 = 0x08;

// ── SABI command encoding ──────────────────────────────────────────────

/// SABI invocation header — 8 bytes.
///
/// Layout (from `samsung-laptop.c::struct sabi_data`):
/// - bytes 0–1: magic 0x5AA5 LE
/// - byte  2:   class (API category)
/// - byte  3:   function (operation within class)
/// - bytes 4–7: data words
///
/// Reference: `samsung-laptop.c` `sabi_command()` / `sabi_data` (line ~165).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SabiCmd {
    /// Class identifier.
    pub class: u8,
    /// Function identifier within class.
    pub function: u8,
    /// Data word 0.
    pub data0: u32,
}

impl SabiCmd {
    /// Encode the SABI command into a 8-byte buffer for SMI invocation.
    ///
    /// Reference: `samsung-laptop.c::sabi_command()` — packs magic,
    /// class, function, and data into the SABI register block before
    /// calling into the SMI handler.
    pub fn encode(&self) -> [u8; 8] {
        let mut buf = [0u8; 8];
        buf[0..2].copy_from_slice(&SABI_MAGIC.to_le_bytes());
        buf[2] = self.class;
        buf[3] = self.function;
        buf[4..8].copy_from_slice(&self.data0.to_le_bytes());
        buf
    }

    /// Decode a SABI response buffer — returns `(status, result)`.
    ///
    /// Reference: `samsung-laptop.c` response parse in `sabi_command()`.
    pub fn decode_response(buf: &[u8; 8]) -> (u8, u32) {
        let status = buf[2];
        let result = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        (status, result)
    }
}

// ── Performance mode ──────────────────────────────────────────────────

/// Samsung performance mode.
/// Reference: `samsung-laptop.c` performance mode enum (~line 600).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SamsungPerfMode {
    Quiet = 0,
    Normal = 1,
    Performance = 2,
}

static PERF_MODE: AtomicU32 = AtomicU32::new(1);

/// Get the current performance mode.
pub fn perf_mode() -> SamsungPerfMode {
    match PERF_MODE.load(Ordering::Relaxed) {
        0 => SamsungPerfMode::Quiet,
        2 => SamsungPerfMode::Performance,
        _ => SamsungPerfMode::Normal,
    }
}

/// Set the Samsung performance mode via SABI.
/// Reference: `samsung-laptop.c` performance-mode SABI write.
pub fn set_perf_mode(mode: SamsungPerfMode) {
    PERF_MODE.store(mode as u32, Ordering::Release);
    let cmd = SabiCmd {
        class: SABI_CLASS_PERF,
        function: 0x13, // SABI_FUNC_SET_PERF
        data0: mode as u32,
    };
    let _ = cmd.encode(); // encode for logging; real SMI call on HW
}

// ── USB charge in sleep ────────────────────────────────────────────────

static USB_CHARGE_SLEEP: AtomicBool = AtomicBool::new(false);

/// Get the USB-charge-in-sleep state.
pub fn usb_charge_sleep_enabled() -> bool {
    USB_CHARGE_SLEEP.load(Ordering::Relaxed)
}

/// Enable or disable USB charging in sleep mode.
/// Reference: `samsung-laptop.c` USB charge in sleep toggle.
pub fn set_usb_charge_sleep(enable: bool) {
    USB_CHARGE_SLEEP.store(enable, Ordering::Release);
    let cmd = SabiCmd {
        class: SABI_CLASS_POWER,
        function: 0x09, // SABI_FUNC_USB_CHARGE
        data0: if enable { 1 } else { 0 },
    };
    let _ = cmd.encode();
}

// ── Hotkey decoder (dual-build leaf) ─────────────────────────────────
//
// The keymap, notify dispatch and ACPI subscription live in
// `narf-drivers-platform-samsung-hotkey` (tracker #3944 lane E),
// shared between the builtin build and the loadable `.ko` over
// the input-report KABI. This facade keeps the SABI surface
// above and delegates the hotkey half.

/// Map Samsung hotkey event codes to `KeyCode`.
/// Reference: `samsung-laptop.c::samsung_keymap[]` sparse keymap (~line 730).
pub fn samsung_keycode(code: u32) -> Option<KeyCode> {
    narf_drivers_platform_samsung_hotkey::defs::key_code(u64::from(code)).map(KeyCode::from_evdev)
}

/// Count of Samsung hotkey events dispatched.
pub fn hotkey_count() -> u32 {
    narf_drivers_platform_samsung_hotkey::builtin::hotkey_count()
}

/// Handle an ACPI notify from the Samsung platform device.
///
/// Samsung uses a custom ACPI device (HID `SAM0002` or `SECL0001`) that
/// fires notifies with SABI-encoded event codes.
/// Reference: `samsung-laptop.c::samsung_acpi_notify()` (~line 800).
pub fn handle_samsung_notify(value: u32) {
    narf_drivers_platform_samsung_hotkey::builtin::handle_notify(u64::from(value));
}

// ── Init ──────────────────────────────────────────────────────────────

/// Initialise the Samsung laptop platform driver.
///
/// Registers the ACPI notify handler for known Samsung ACPI device HIDs
/// through the dual-build hotkey leaf, unless the
/// `samsung-hotkey-module-only` feature leaves the device to the
/// loadable module (tracker #3944; the config `"m"` row sequences
/// after draft #3965).
/// Reference: `samsung-laptop.c::samsung_laptop_init()`.
pub fn init() {
    #[cfg(not(feature = "samsung-hotkey-module-only"))]
    narf_drivers_platform_samsung_hotkey::builtin::register();
}

// ── Test helpers ──────────────────────────────────────────────────────

/// Reset Samsung driver state for tests.
#[doc(hidden)]
pub fn __test_reset() {
    narf_drivers_platform_samsung_hotkey::builtin::__test_reset();
    PERF_MODE.store(1, Ordering::Relaxed);
    USB_CHARGE_SLEEP.store(false, Ordering::Relaxed);
}
