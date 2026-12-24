// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `backlight` trigger maths, shared by the module and the smokes.

/// `narf_led_activity` backlight states.
pub const PANEL_OFF: u64 = 0;
pub const PANEL_ON: u64 = 1;
pub const NO_PANEL: u64 = 2;

/// Whether the LED is lit for a backlight state and `inverted`.
#[must_use]
pub fn lit(state: u64, inverted: bool) -> bool {
    let on = state != PANEL_OFF;
    on != inverted
}

/// Parse `inverted`: any unsigned number, non-zero meaning on (Linux
/// `kstrtoul` then `!!`).
#[must_use]
pub fn parse_flag(s: &str) -> Option<bool> {
    s.trim().parse::<u64>().ok().map(|v| v != 0)
}
