// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `leds-gpio` level maths.

use crate::desc::DefaultState;

/// The raw line level for LED level `level` (`gpio_led_set`: any
/// non-zero level is on; an active-low LED is lit by a low line).
pub fn line_high(level: u32, active_low: bool) -> bool {
    (level != 0) != active_low
}

/// The level `default-state` sets before registration, or `None` for
/// `keep`.
pub fn initial_level(state: DefaultState) -> Option<u32> {
    match state {
        DefaultState::Off => Some(0),
        DefaultState::On => Some(1),
        DefaultState::Keep => None,
    }
}
