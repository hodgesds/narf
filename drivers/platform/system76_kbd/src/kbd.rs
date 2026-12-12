// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2023 System76
// Linux sources for portions of this file:
// - drivers/platform/x86/system76_acpi.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc6/drivers/platform/x86/system76_acpi.c
//   Original authors: System76
// Modified for NARF. Attribution updated 2026-12-12.

//! The keyboard-backlight state machine (both builds, pure).
//!
//! Linux `system76_probe`'s keyboard-backlight setup and the
//! `kb_led_hotkey_*` handlers, with the AML calls lifted out: each
//! function takes the values Linux reads and returns the write Linux
//! would make, so the module build only moves values between these
//! functions and `narf_aml_evaluate_method`. No allocation, no
//! slicing, no panicking paths.

use crate::defs::{
    notify, MethodName, GKBB, GKBL, KB_COLORS, KB_COLOR_WHITE, KB_LEVELS, KB_MAX_FULL,
    KB_MAX_OLD_WHITE, KB_TOGGLE_DEFAULT, SKBB, SKBL,
};

/// Which pair of brightness methods the firmware has (Linux tests
/// `acpi_has_method(..., "GKBK")` at every use).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Methods {
    /// `GKBK` exists: brightness through `GKBB` / `SKBB`.
    New,
    /// No `GKBK`: brightness through `GKBL` / `SKBL`.
    Old,
}

impl Methods {
    /// The method that reads the brightness.
    pub const fn get(self) -> MethodName {
        match self {
            Methods::New => GKBB,
            Methods::Old => GKBL,
        }
    }

    /// The method that writes the brightness.
    pub const fn set(self) -> MethodName {
        match self {
            Methods::New => SKBB,
            Methods::Old => SKBL,
        }
    }
}

/// `enum kbled_type`, plus the values Linux stores without matching
/// one (a `GKBK` result outside 0..=2, or its `-ENODEV` on a failed
/// read).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KbledType {
    /// `KBLED_NONE`: no keyboard LED; nothing is registered.
    None,
    /// `KBLED_WHITE`.
    White,
    /// `KBLED_RGB`: the colour hotkey works.
    Rgb,
    /// Any other `GKBK` value. Linux registers the LED with no
    /// maximum set, which the LED core turns into `LED_FULL` (255).
    Other,
}

/// What the probe decided about the keyboard backlight.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KbdSetup {
    /// Brightness method pair.
    pub methods: Methods,
    /// Keyboard kind.
    pub kind: KbledType,
    /// Classdev maximum brightness (never 0).
    pub max_brightness: u32,
    /// Initial `kb_toggle_brightness`.
    pub toggle_brightness: u32,
    /// Whether the probe writes `SKBC(0xFFFFFF)` after deciding (the
    /// new-interface RGB case; on the old interface the `SKBC` write
    /// is how the module detects RGB, so it has already happened).
    pub write_white: bool,
}

impl KbdSetup {
    /// Whether the LED is registered (`kbled_type != KBLED_NONE`).
    pub const fn has_led(&self) -> bool {
        !matches!(self.kind, KbledType::None)
    }
}

/// Probe setup on firmware that has `GKBK`. `gkbk` is the value it
/// returned, or `None` when the read failed (Linux then stores
/// `-ENODEV` as the type, which matches no case).
pub fn setup_new(gkbk: Option<u64>) -> KbdSetup {
    // `system76_get` returns an `int`, so the value is truncated
    // before it is compared with the enum.
    let kind = match gkbk.map(|v| v as u32 as i32) {
        Some(0) => KbledType::None,
        Some(1) => KbledType::White,
        Some(2) => KbledType::Rgb,
        _ => KbledType::Other,
    };
    let (toggle_brightness, write_white) = match kind {
        KbledType::White => (KB_TOGGLE_DEFAULT, false),
        KbledType::Rgb => (KB_TOGGLE_DEFAULT, true),
        KbledType::None | KbledType::Other => (0, false),
    };
    KbdSetup {
        methods: Methods::New,
        kind,
        max_brightness: KB_MAX_FULL,
        toggle_brightness,
        write_white,
    }
}

/// Probe setup on firmware without `GKBK`. `has_skbc` is whether the
/// `SKBC` method exists.
pub fn setup_old(has_skbc: bool) -> KbdSetup {
    if has_skbc {
        KbdSetup {
            methods: Methods::Old,
            kind: KbledType::Rgb,
            max_brightness: KB_MAX_FULL,
            toggle_brightness: KB_TOGGLE_DEFAULT,
            write_white: false,
        }
    } else {
        KbdSetup {
            methods: Methods::Old,
            kind: KbledType::White,
            max_brightness: KB_MAX_OLD_WHITE,
            toggle_brightness: 0,
            write_white: false,
        }
    }
}

/// A `system76_notify` value this driver acts on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Hotkey {
    /// `0x80`: re-read the brightness the firmware set.
    Hardware,
    /// `0x81`: toggle.
    Toggle,
    /// `0x82`: one step down.
    Down,
    /// `0x83`: one step up.
    Up,
    /// `0x84`: next colour.
    Color,
}

impl Hotkey {
    /// Decode a notify value. `None` for the screen-lock key (an input
    /// event, which a module cannot raise) and every other value.
    pub const fn from_notify(value: u64) -> Option<Self> {
        match value {
            notify::HARDWARE => Some(Hotkey::Hardware),
            notify::TOGGLE => Some(Hotkey::Toggle),
            notify::DOWN => Some(Hotkey::Down),
            notify::UP => Some(Hotkey::Up),
            notify::COLOR => Some(Hotkey::Color),
            _ => None,
        }
    }
}

/// An AML write the state machine asks for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Write {
    /// Write the brightness method (`SKBB` / `SKBL`) with this value.
    Brightness(u32),
    /// Write `SKBC` with this colour.
    Color(u32),
}

/// The driver's cached keyboard state (`kb_brightness`,
/// `kb_toggle_brightness`, `kb_color`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KbdState {
    /// Last brightness set or read back (`kb_led_get` returns it).
    pub brightness: u32,
    /// Brightness the toggle hotkey restores.
    pub toggle_brightness: u32,
    /// Current colour (RGB keyboards).
    pub color: u32,
}

impl KbdState {
    /// The state right after probe.
    pub const fn after_probe(setup: &KbdSetup) -> Self {
        KbdState {
            brightness: 0,
            toggle_brightness: setup.toggle_brightness,
            color: if matches!(setup.kind, KbledType::Rgb) {
                KB_COLOR_WHITE
            } else {
                0
            },
        }
    }

    /// `kb_led_set`: cache the value, then write it.
    pub fn set_brightness(&mut self, value: u32) -> Write {
        self.brightness = value;
        Write::Brightness(value)
    }

    /// `kb_led_hotkey_hardware` after the read: `raw` is what the read
    /// method returned. A negative value (as an `int`) is ignored.
    pub fn hardware_changed(&mut self, raw: u64) {
        let value = raw as u32 as i32;
        if value >= 0 {
            self.brightness = value as u32;
        }
    }

    /// `kb_led_hotkey_toggle` / `_down` / `_up` / `_color`. Returns the
    /// write to make, if any. [`Hotkey::Hardware`] needs a read first
    /// (see [`KbdState::hardware_changed`]) and returns `None` here.
    pub fn hotkey(&mut self, key: Hotkey, kind: KbledType) -> Option<Write> {
        match key {
            Hotkey::Hardware => None,
            Hotkey::Toggle => {
                if self.brightness > 0 {
                    self.toggle_brightness = self.brightness;
                    Some(self.set_brightness(0))
                } else {
                    Some(self.set_brightness(self.toggle_brightness))
                }
            }
            Hotkey::Down => {
                if self.brightness > 0 {
                    let current = self.brightness;
                    KB_LEVELS
                        .iter()
                        .rev()
                        .find(|level| **level < current)
                        .map(|level| self.set_brightness(*level))
                } else {
                    Some(self.set_brightness(self.toggle_brightness))
                }
            }
            Hotkey::Up => {
                if self.brightness > 0 {
                    let current = self.brightness;
                    KB_LEVELS
                        .iter()
                        .find(|level| **level > current)
                        .map(|level| self.set_brightness(*level))
                } else {
                    Some(self.set_brightness(self.toggle_brightness))
                }
            }
            Hotkey::Color => {
                if !matches!(kind, KbledType::Rgb) {
                    return None;
                }
                if self.brightness > 0 {
                    self.color = next_color(self.color);
                    Some(Write::Color(self.color))
                } else {
                    Some(self.set_brightness(self.toggle_brightness))
                }
            }
        }
    }
}

/// The colour after `current` in [`KB_COLORS`], wrapping; the first
/// colour when `current` is not in the table.
pub fn next_color(current: u32) -> u32 {
    let mut found = false;
    for color in KB_COLORS.iter() {
        if found {
            return *color;
        }
        if *color == current {
            found = true;
        }
    }
    KB_COLOR_WHITE
}
