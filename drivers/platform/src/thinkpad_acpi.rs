// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! ThinkPad ACPI platform driver.
//!
//! Implements the Lenovo ThinkPad-specific ACPI surface:
//!   - HKEY hotkey decode (Fn+F1–F12, volume, brightness, mute, mic-mute,
//!     wireless toggle, tablet mode for Yoga/X1 Fold families) lives in
//!     the dual-build leaf `drivers/platform/thinkpad_hkey` (tracker
//!     #3944 lane E); this file delegates its HKEY half there and
//!     re-exports the decode surface.
//!   - LED control lives in the dual-build driver crate
//!     `drivers/platform/thinkpad_led` (tracker #2448): keyboard
//!     backlight, mute/micmute LEDs, and the Linux-safe generic LEDs
//!     (power, standby, lid-logo dot, ThinkVantage) — three separate
//!     mechanisms, never one setter. This file keeps only the HKEY
//!     dispatch; its 0x60C0 arm calls back into the LED crate to
//!     re-assert the mic-mute state.
//!   - Battery charge control: the HKEY battery hook in
//!     `battery_charge::thinkpad` (thresholds, `charge_behaviour`)
//!   - Fan control: level set via the EC field
//!     `\_SB.PCI0.LPC0.EC0.HFSP` (8-bit, offset 0x2F, `dsdt.dsl:5201`).
//!     `\_HFNF` does not exist in this firmware (zero hits, decompiled +
//!     raw AML), so no method call can ever drive the fan. No fan-speed
//!     readback is wired — do not claim RPM from HFSP.
//!   - Dock detection via HKEY notify value 0x4010 / 0x4011
//!
//! ## Linux references (GPL-2.0-or-later, cited post-relicense 2026-05-20)
//!
//! - `drivers/platform/x86/thinkpad_acpi.c` — main driver (~10 000 lines).
//!   Key functions:
//!   - `hotkey_decode_one_event()` — HKEY notify decode (line ~1400).
//!   - `led_set_status()` — generic LEDs via the EC `LED` object,
//!     NEW mode (Linux 7.4-rc2 `thinkpad_acpi.c:5646`).
//!   - `kbdlight_set_level()` — keyboard-backlight level via HKEY
//!     `MLCS` / `MLCG` (`thinkpad_acpi.c:5108`).
//!   - `tpacpi_led_set()` — mute/micmute LEDs ONLY, via HKEY `SSMS` /
//!     `MMTS` (`thinkpad_acpi.c:9409`); it is not a generic LED
//!     setter and builds no packed byte.
//!   - `fan_set_level()` — writes the fan level (line ~6600). Linux
//!     evaluates `\HFNF` on firmware that declares it; this firmware
//!     does not, so NARF writes the EC field HFSP directly instead
//!     (see `set_fan_level`).
//!
//! ## HKEY device
//!
//! The HKEY device (`LEN0268` / `IBM0068` / `LEN0018`) exposes a `_Q?? → HKEY`
//! notify chain. Notify values live in specific ranges:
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
//! Reference: `thinkpad_acpi.c::tp_features` enum + notify handler
//! `hotkey_notify_hotkey()`.

extern crate alloc;

use core::sync::atomic::{AtomicU32, Ordering};

use narf_input::KeyCode;

// ── HKEY notify-value ranges (dual-build leaf) ────────────────────────
//
// The decode, keymap, notify dispatch and ACPI subscription live
// in `narf-drivers-platform-thinkpad-hkey` (tracker #3944 lane
// E), shared between the builtin build and the loadable `.ko`
// over the input-report KABI. The names below are re-exported so
// existing facade consumers keep their paths.

pub use narf_drivers_platform_thinkpad_hkey::defs::{
    decode_hkey_event, HkeyEvent, HKEY_DOCK_IN, HKEY_DOCK_OUT, HKEY_FN_RANGE_HI, HKEY_FN_RANGE_LO,
    HKEY_MIC_MUTE_LED, HKEY_TABLET_ENTER, HKEY_TABLET_EXIT,
};

// ── Fan control ────────────────────────────────────────────────────────

/// Fan speed levels (0 = auto/firmware, 1–7 = explicit speeds, 255 = max).
/// Written to the EC field `\_SB.PCI0.LPC0.EC0.HFSP` (see `set_fan_level`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FanLevel {
    Auto = 0,
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
    L5 = 5,
    L6 = 6,
    L7 = 7,
    FullSpeed = 255,
}

/// Last-written fan level.
static FAN_LEVEL: AtomicU32 = AtomicU32::new(0);

/// Read the current fan level as set by `set_fan_level`.
pub fn fan_level() -> FanLevel {
    match FAN_LEVEL.load(Ordering::Relaxed) {
        0 => FanLevel::Auto,
        1 => FanLevel::L1,
        2 => FanLevel::L2,
        3 => FanLevel::L3,
        4 => FanLevel::L4,
        5 => FanLevel::L5,
        6 => FanLevel::L6,
        7 => FanLevel::L7,
        _ => FanLevel::FullSpeed,
    }
}

/// Set fan speed level by writing the EC field HFSP.
///
/// `\_SB.PCI0.LPC0.EC0.HFSP` is an 8-bit field at EC offset 0x2F
/// (`Field (ECOR, ByteAcc, NoLock, Preserve)`, `dsdt.dsl:5201`); the
/// firmware itself writes it (e.g. `HFSP = 0x00` on S1 entry,
/// `dsdt.dsl:809`). Linux `thinkpad_acpi.c::fan_set_level()` evaluates
/// `\HFNF` instead, but this firmware declares no `\HFNF` at all
/// (zero hits, decompiled + raw AML), so evaluating it can never
/// drive the fan — the level goes to the EC field directly.
///
/// No fan-speed readback is wired here: HFSP is the set-level field,
/// not an RPM source, and no DSDT reader for it is claimed.
pub fn set_fan_level(level: FanLevel) {
    let lvl = level as u64;
    FAN_LEVEL.store(lvl as u32, Ordering::Release);
    let _ = narf_aml::oregion::write_field(r"\_SB.PCI0.LPC0.EC0.HFSP", lvl);
}

// ── HKEY hotkey decoder (dual-build leaf) ─────────────────────────────

/// Map a ThinkPad HKEY Fn-key notify value to a `KeyCode`.
///
/// Reference: `thinkpad_acpi.c` `hotkey_map` — `tp_acpi_hkey_event`
/// sparse keymap (line ~1370–1450). The table itself lives in the
/// leaf (`defs::key_code`, evdev codes); this wrapper keeps the
/// facade's `KeyCode` surface.
pub fn hkey_to_keycode(hkey: u32) -> Option<KeyCode> {
    narf_drivers_platform_thinkpad_hkey::defs::key_code(hkey).map(KeyCode::from_evdev)
}

/// Number of HKEY Fn-key events dispatched since init.
pub fn hotkey_count() -> u32 {
    narf_drivers_platform_thinkpad_hkey::builtin::hotkey_count()
}

/// Number of dock-connected events dispatched since init.
pub fn dock_in_count() -> u32 {
    narf_drivers_platform_thinkpad_hkey::builtin::dock_in_count()
}

/// Process a raw HKEY ACPI notify value.
///
/// Called by the ACPI notify dispatcher when any notify arrives on the
/// HKEY device (`LEN0268` / `IBM0068`). Decodes the value, bumps stats,
/// and pushes a key event into `narf_input` when appropriate — all in
/// the leaf's shared notify logic.
///
/// Reference: `thinkpad_acpi.c::hotkey_inputdev_send_key()` + the
/// switch statement in the notify handler.
pub fn handle_hkey_notify(value: u32) {
    narf_drivers_platform_thinkpad_hkey::builtin::handle_notify(value);
}

// ── Init ───────────────────────────────────────────────────────────────

/// Initialise the ThinkPad ACPI platform driver.
///
/// Registers the HKEY notify handler with the AML dispatcher so that
/// `handle_hkey_notify` is called whenever the HKEY device fires a
/// notify. HKEY is identified by multiple HIDs depending on firmware
/// generation:
///   `LEN0268` (newer ThinkPad, post-2010)
///   `IBM0068` (older ThinkPad, pre-2010)
///   `LEN0018` (some ultrabooks)
///
/// Reference: `thinkpad_acpi.c::tpacpi_acpi_driver_init()` — installs
/// the notify handler for each HKEY HID variant.
pub fn init() {
    // Hotkey subscription through the dual-build leaf, unless the
    // `thinkpad-hkey-module-only` feature leaves the HKEY notifies
    // to the loadable module (tracker #3944; the config `"m"` row
    // sequences after draft #3965). The battery/fan surface below
    // stays builtin either way.
    #[cfg(not(feature = "thinkpad-hkey-module-only"))]
    narf_drivers_platform_thinkpad_hkey::builtin::register();
    let mut hkey = None;
    for hid in &["LEN0268", "IBM0068", "LEN0018"] {
        for dev in narf_aml::find_all_devices_by_hid(hid) {
            hkey.get_or_insert(dev.path);
        }
    }
    if let Some(hkey) = hkey {
        // The battery subdriver (`tpacpi_battery_init`) on `hkey_handle`.
        let _ = crate::battery_charge::thinkpad::register(&hkey);
        // An HKEY device is present, so the EC fan field HFSP is too:
        // expose it as a CoolingDevice so the thermal governor can
        // drive it (#911).
        crate::fan::register_thinkpad_fan();
    }
}

// ── Test helpers ───────────────────────────────────────────────────────

/// Reset all ThinkPad driver state for unit tests.
#[doc(hidden)]
pub fn __test_reset() {
    narf_drivers_platform_thinkpad_hkey::builtin::__test_reset();
    FAN_LEVEL.store(0, Ordering::Relaxed);
}
